# buapedb

Database access for Buape.

```sh
brew install buape/tap/buapedb
```

```sh
buapedb list
buapedb orbit
buapedb orbit --write
buapedb kiai --renew <id>
buapedb orbit --end
```

Sign in with Buape Auth, give a reason, and complete MFA. Paste the copied connection URL into your database tool. The password stays masked unless copying fails. Use `--json` for scripts.

## b4 test database

```sh
buapedb test
```

The CLI prints or copies a URL for `127.0.0.1:55432`. Open the SSH forward before connecting to Postgres:

```sh
ssh -N -L 127.0.0.1:55432:127.0.0.1:55432 root@b4.buape.com
```

The fixture is `fixture.entries`. Add `--write` to request write access.

## Deploy the Worker

The Worker is in `worker/` and deploys as `buapedb`. Configure `SESSION_KEY` and `DISCORD_WEBHOOK_URL` as Worker secrets, then deploy from this repo with `bun x cf deploy`. The Postgres broker SQL is in `worker/db/`.

## Development

```sh
bun install --frozen-lockfile
bun run typecheck
bun run lint
bun run build
```

Version tags (`v0.1.0`) build macOS ARM/Intel and Linux Intel binaries and update the Homebrew tap.
