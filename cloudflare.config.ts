import { bindings, defineConfig, triggers } from "cf/config"

export default defineConfig({
	worker: {
		name: "buapedb",
		entrypoint: "./worker/index.ts",
		compatibilityDate: "2026-12-29",
		compatibilityFlags: ["nodejs_compat"],
		workersDev: true,
		previewUrls: false,
		observability: {
			enabled: true,
			logs: { enabled: true, invocationLogs: false },
		},
		env: {
			DB_ORBIT: bindings.hyperdrive({ id: "e1dba3e051704ab49396cb6ad8cbfae9" }),
			DB_KIAI: bindings.hyperdrive({ id: "341054b1154e420aa3a340b84639e9ed" }),
			DB_TEST: bindings.hyperdrive({ id: "5e80e0966b804e878cf0d198f0dab1ee" }),
			OIDC_ISSUER: bindings.text(
				"https://auth.buape.com/application/o/buapedb/",
			),
			OIDC_CLIENT_ID: bindings.text("buapedb"),
			SESSION_KEY: bindings.secret(),
			DISCORD_NOTIFY_USER_ID: bindings.text("439223656200273932"),
			DATABASES: bindings.text(
				JSON.stringify([
					{
						name: "orbit",
						binding: "DB_ORBIT",
						url: "postgresql://b1.buape.com:41010/orbit?sslmode=require",
						ro: ["Infrastructure Team"],
						rw: ["Orbit Team"],
					},
					{
						name: "kiai",
						binding: "DB_KIAI",
						url: "postgresql://b2.buape.com:41015/kiai?sslmode=require",
						ro: ["Infrastructure Team"],
						rw: ["Core Team", "Kiai Developer"],
					},
					{
						name: "test",
						binding: "DB_TEST",
						url: "postgresql://127.0.0.1:55432/buapedb_test?sslmode=require",
						ro: ["Infrastructure Team"],
						rw: ["Infrastructure Team"],
					},
				]),
			),
		},
		triggers: [triggers.scheduled({ schedule: "* * * * *" })],
	},
})
