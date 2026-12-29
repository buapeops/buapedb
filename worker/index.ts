import type {
	ExecutionContext,
	Hyperdrive,
	ScheduledController,
} from "@cloudflare/workers-types"
import { createRemoteJWKSet, jwtVerify, SignJWT } from "jose"
import postgres from "postgres"
import { z } from "zod"

const loginProof = z.base64url().length(43)
const leaseId = z.uuidv4()
const mode = z.enum(["ro", "rw"])
const groups = z.array(z.string())
const targetConfig = z
	.array(
		z.object({
			name: z.string().regex(/^[a-z][a-z0-9-]{0,31}$/),
			binding: z.string().regex(/^DB_[A-Z0-9_]+$/),
			url: z.url({ protocol: /^postgres(?:ql)?$/ }).refine((value) => {
				const url = new URL(value)
				return (
					!url.username && !url.password && !url.hash && url.pathname.length > 1
				)
			}),
			ro: groups,
			rw: groups,
		}),
	)
	.min(1)
const redirectUri = "http://127.0.0.1:8250/oidc/callback"
const tokenSchema = z.object({
	sub: z.string().min(1),
	name: z.string().min(1).max(200),
	groups,
})
const discovery = z.object({
	issuer: z.url({ protocol: /^https$/ }),
	authorization_endpoint: z.url({ protocol: /^https$/ }),
	token_endpoint: z.url({ protocol: /^https$/ }),
	jwks_uri: z.url({ protocol: /^https$/ }),
})
const json = (body: unknown, status = 200) =>
	Response.json(body, {
		status,
		headers: {
			"Cache-Control": "no-store",
			"X-Content-Type-Options": "nosniff",
		},
	})

interface Env {
	[key: string]: string | Hyperdrive | undefined
	OIDC_ISSUER: string
	OIDC_CLIENT_ID: string
	SESSION_KEY: string
	DATABASES: string
	DISCORD_WEBHOOK_URL?: string
	DISCORD_NOTIFY_USER_ID: string
}

function databases(env: Env) {
	const targets = targetConfig.parse(JSON.parse(env.DATABASES))
	if (
		new Set(targets.map((target) => target.name)).size !== targets.length ||
		new Set(targets.map((target) => target.binding)).size !== targets.length
	)
		throw new Error("Duplicate database configuration")
	return targets.map((target) => ({
		...target,
		connect() {
			const binding = env[target.binding]
			if (typeof binding !== "object" || !binding.connectionString)
				throw new Error("Database binding missing")
			return postgres(binding.connectionString, {
				max: 1,
				connect_timeout: 5,
				idle_timeout: 5,
			})
		},
	}))
}

async function oidc(env: Env) {
	const res = await fetch(
		new URL(".well-known/openid-configuration", env.OIDC_ISSUER),
		{
			redirect: "error",
			signal: AbortSignal.timeout(5000),
		},
	)
	if (!res.ok) throw new Error("OIDC discovery is unavailable")
	const provider = discovery.parse(await res.json())
	const origin = new URL(env.OIDC_ISSUER).origin
	if (
		provider.issuer !== env.OIDC_ISSUER ||
		[
			provider.authorization_endpoint,
			provider.token_endpoint,
			provider.jwks_uri,
		].some((url) => new URL(url).origin !== origin)
	)
		throw new Error("OIDC provider mismatch")
	return provider
}

function sessionKey(env: Env) {
	return new TextEncoder().encode(loginProof.parse(env.SESSION_KEY))
}

async function maintain(env: Env) {
	const outcomes = await Promise.allSettled(
		databases(env).map(async (target) => {
			const sql = target.connect()
			let errors = 0
			try {
				const expired = await sql<
					{ id: string }[]
				>`SELECT buapedb.expired() AS id`
				for (const { id } of expired) {
					try {
						const [lease] =
							await sql`SELECT buapedb.disable(${id}, NULL) AS disabled`
						if (lease?.disabled) {
							const [drop] =
								await sql`SELECT buapedb.drop_disabled(${id}) AS done`
							if (!drop?.done) errors++
						}
					} catch {
						errors++
					}
				}
				if (env.DISCORD_WEBHOOK_URL) {
					const notifyUser = z
						.string()
						.regex(/^\d{17,20}$/)
						.parse(env.DISCORD_NOTIFY_USER_ID)
					const webhook = new URL(env.DISCORD_WEBHOOK_URL)
					if (
						webhook.origin !== "https://discord.com" ||
						!/^\/api\/webhooks\/\d+\/[\w-]+$/.test(webhook.pathname) ||
						webhook.username ||
						webhook.password
					)
						throw new Error("Invalid Discord webhook configuration")
					webhook.search = "?wait=true"
					const events = await sql<
						{
							id: string
							delivery: string
							actor: string
							username: string
							mode: string
							attempts: number
							issued_at: Date
						}[]
					>`SELECT * FROM buapedb.claim_notifications()`
					for (const event of events) {
						const access =
							event.mode === "rw"
								? "<:b_yellow:1587598892533284906> Read/write"
								: "<:b_gray:1587598889416921234> Read-only"
						let retryAfter: number | null = Math.min(
							3600,
							2 ** Math.min(event.attempts + 2, 12),
						)
						try {
							const res = await fetch(webhook, {
								method: "POST",
								redirect: "error",
								signal: AbortSignal.timeout(5000),
								headers: { "Content-Type": "application/json" },
								body: JSON.stringify({
									allowed_mentions: { parse: [], users: [notifyUser] },
									content: [
										`### ${access} database credential issued`,
										`<@${notifyUser}>`,
										`**Actor:** \`${event.actor.replace(/[\r\n`]/g, " ").replaceAll("<", "‹")}\``,
										`**Database role:** \`${target.name}-${event.mode}\``,
										`**Postgres login:** \`${event.username}\``,
										`**Request:** \`${event.id}\``,
										`**Issued:** <t:${Math.floor(event.issued_at.getTime() / 1000)}:F>`,
									].join("\n"),
								}),
							})
							if (res.ok) retryAfter = null
							else if (res.status === 429) {
								const delay = Number(res.headers.get("Retry-After"))
								if (Number.isFinite(delay))
									retryAfter = Math.max(1, Math.ceil(delay))
							}
							await res.body?.cancel()
						} catch {
							// Keep the event pending for retry.
						}
						await sql`SELECT buapedb.finish_notification(${event.id}, ${event.delivery}, ${retryAfter})`
						if (retryAfter !== null) errors++
					}
				}
			} finally {
				await sql.end({ timeout: 2 })
			}
			if (errors) throw new Error("Maintenance needs retry")
		}),
	)
	if (outcomes.some((result) => result.status === "rejected"))
		throw new Error("Database maintenance or notification delivery failed")
}

export default {
	async fetch(request: Request, env: Env, _ctx: ExecutionContext) {
		const path = new URL(request.url).pathname
		try {
			if (path === "/health" && request.method === "GET") {
				await Promise.all(
					databases(env).map(async (target) => {
						const sql = target.connect()
						try {
							await sql`SELECT 1`
						} finally {
							await sql.end({ timeout: 2 })
						}
					}),
				)
				return json({ ok: true })
			}
			if (path === "/v1/auth/start" && request.method === "POST") {
				const proof = z
					.object({
						challenge: loginProof,
						state: loginProof,
						nonce: loginProof,
					})
					.parse(await request.json())
				const provider = await oidc(env)
				const url = new URL(provider.authorization_endpoint)
				url.search = new URLSearchParams({
					client_id: env.OIDC_CLIENT_ID,
					redirect_uri: redirectUri,
					response_type: "code",
					scope: "openid profile email",
					state: proof.state,
					nonce: proof.nonce,
					code_challenge: proof.challenge,
					code_challenge_method: "S256",
				}).toString()
				return json({ url: url.href })
			}
			if (path === "/v1/auth/exchange" && request.method === "POST") {
				const input = z
					.object({
						code: z.string().min(1).max(2048),
						verifier: loginProof,
						nonce: loginProof,
					})
					.parse(await request.json())
				const provider = await oidc(env)
				const exchange = await fetch(provider.token_endpoint, {
					method: "POST",
					redirect: "error",
					signal: AbortSignal.timeout(10000),
					body: new URLSearchParams({
						grant_type: "authorization_code",
						code: input.code,
						code_verifier: input.verifier,
						client_id: env.OIDC_CLIENT_ID,
						redirect_uri: redirectUri,
					}),
				})
				if (!exchange.ok) return json({ errors: ["Sign-in failed"] }, 401)
				const tokens = z
					.object({ id_token: z.string() })
					.parse(await exchange.json())
				const { payload } = await jwtVerify(
					tokens.id_token,
					createRemoteJWKSet(new URL(provider.jwks_uri), {
						timeoutDuration: 5000,
					}),
					{
						algorithms: ["RS256"],
						issuer: provider.issuer,
						audience: env.OIDC_CLIENT_ID,
						requiredClaims: ["sub", "iat", "exp", "nonce"],
						maxTokenAge: "5 min",
					},
				)
				if (
					payload.nonce !== input.nonce ||
					(Array.isArray(payload.aud) &&
						payload.aud.length > 1 &&
						payload.azp !== env.OIDC_CLIENT_ID)
				)
					return json({ errors: ["Sign-in failed"] }, 401)
				const user = tokenSchema.parse({
					sub: payload.sub,
					name: payload.preferred_username,
					groups: payload.groups,
				})
				const session = await new SignJWT(user)
					.setProtectedHeader({ alg: "HS256", typ: "buapedb-session" })
					.setIssuedAt()
					.setIssuer(provider.issuer)
					.setAudience("buapedb")
					.setExpirationTime("15m")
					.sign(sessionKey(env))
				return json({ auth: { client_token: session, lease_duration: 900 } })
			}
			const token = request.headers
				.get("Authorization")
				?.match(/^Bearer ([\w.-]+)$/)?.[1]
			if (!token) return json({ errors: ["Sign-in required"] }, 401)
			const session = await jwtVerify(token, sessionKey(env), {
				algorithms: ["HS256"],
				issuer: env.OIDC_ISSUER,
				audience: "buapedb",
				typ: "buapedb-session",
				requiredClaims: ["exp", "sub", "iat"],
				maxTokenAge: "15 min",
			}).catch(() => null)
			if (!session) return json({ errors: ["Sign-in required"] }, 401)
			const user = tokenSchema.parse(session.payload)
			if (path === "/v1/auth/session" && request.method === "GET")
				return json({
					data: {
						ttl: Math.max(
							0,
							(session.payload.exp ?? 0) - Math.floor(Date.now() / 1000),
						),
					},
				})
			const targets = databases(env).map((entry) => ({
				...entry,
				modes: (["ro", "rw"] as const).filter((mode) =>
					[...entry[mode], ...(mode === "ro" ? entry.rw : [])].some((group) =>
						user.groups.includes(group),
					),
				),
			}))
			if (path === "/v1/databases" && request.method === "GET")
				return json(
					targets.flatMap((target) =>
						target.modes.map((m) => ({
							database: target.name,
							role: `${target.name}-${m}`,
							url: target.url,
							path: `databases/${target.name}/creds/${m}`,
						})),
					),
				)
			const issue = /^\/v1\/databases\/([a-z0-9-]+)\/creds\/(ro|rw)$/.exec(path)
			if (issue && request.method === "POST") {
				const target = targets.find(
					(entry) =>
						entry.name === issue[1] &&
						entry.modes.includes(mode.parse(issue[2])),
				)
				if (!target) return json({ errors: ["Access denied"] }, 403)
				const password = btoa(
					String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))),
				)
					.replaceAll("+", "-")
					.replaceAll("/", "_")
					.replace(/=+$/, "")
				const id = crypto.randomUUID()
				const sql = target.connect()
				try {
					const [credentials] = await sql<
						{ username: string; expires_at: Date }[]
					>`SELECT * FROM buapedb.issue(${id}, ${user.sub}, ${user.name}, ${issue[2]}, ${password}, ${900})`
					if (!credentials) throw new Error("Missing credentials")
					return json({
						lease_id: `${target.name}/${id}`,
						lease_duration: Math.max(
							0,
							Math.floor(
								(credentials.expires_at.getTime() - Date.now()) / 1000,
							),
						),
						renewable: true,
						data: { username: credentials.username, password },
					})
				} finally {
					await sql.end({ timeout: 2 })
				}
			}
			if (
				request.method === "POST" &&
				(path === "/v1/sys/leases/renew" || path === "/v1/sys/leases/revoke")
			) {
				const input = z
					.object({ lease_id: z.string().max(69) })
					.parse(await request.json())
				const [database, value, extra] = input.lease_id.split("/")
				const target = targets.find((entry) => entry.name === database)
				const id = leaseId.safeParse(value)
				if (!target || !id.success || extra !== undefined)
					return json({ errors: ["Invalid lease"] }, 400)
				const sql = target.connect()
				try {
					if (path.endsWith("/renew")) {
						const [lease] = await sql<
							{ expires_at: Date | null }[]
						>`SELECT buapedb.renew(${id.data}, ${user.sub}, ARRAY[${target.modes.includes("ro") ? "ro" : null}::text, ${target.modes.includes("rw") ? "rw" : null}::text], ${900}) AS expires_at`
						if (!lease?.expires_at)
							return json({ errors: ["Lease unavailable for renewal"] }, 404)
						return json({
							lease_id: input.lease_id,
							lease_duration: Math.max(
								0,
								Math.floor((lease.expires_at.getTime() - Date.now()) / 1000),
							),
							renewable: true,
						})
					}
					const [lease] =
						await sql`SELECT buapedb.disable(${id.data}, ${user.sub}) AS disabled`
					if (lease?.disabled) {
						const [drop] =
							await sql`SELECT buapedb.drop_disabled(${id.data}) AS done`
						if (!drop?.done)
							return json(
								{ errors: ["Login disabled; cleanup needs retry"] },
								503,
							)
					}
					return new Response(null, {
						status: 204,
						headers: { "Cache-Control": "no-store" },
					})
				} finally {
					await sql.end({ timeout: 2 })
				}
			}
			return json({ errors: ["Not found"] }, 404)
		} catch (error) {
			if (error instanceof z.ZodError || error instanceof SyntaxError)
				return json({ errors: ["Invalid request"] }, 400)
			console.error("buapedb request failed")
			return json({ errors: ["Service unavailable"] }, 503)
		}
	},
	async scheduled(_event: ScheduledController, env: Env) {
		await maintain(env)
	},
}
