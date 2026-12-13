# fChat-relay-shipd

[fChat](https://github.com/plainskill/fChat) relay, packaged for
[shipd](https://github.com/plainskill/shipd): `git push`, then `shipd deploy`.

This repo is the relay from fChat (`main.go` + `relay/` package) with a
shipd-friendly front door. Canonical home is Forgejo
(gt.plainskill.net/plainskill/fChat-relay-shipd); GitHub is a mirror.
Requires v0.2.0+ fChat clients (domain-separated DER relay auth):

- listens on `$PORT` (shipd convention), else `-addr`, else `:8080`
- stores its SQLite database at **`/data/relay.db`** when `/data` exists
  (shipd bind-mounts a persistent directory there, so messages survive
  redeploys); locally it falls back to `./relay.db`
- accepts every setting from the environment, so secrets come from
  `shipd deploy --env` / `.shipd.env` instead of argv
  (precedence: explicit flag > `FCHAT_*` env > default)
- serves a small info page at `/` (shipd's health probe) and `ok` at
  `/health`; WebSocket API at `/ws/`, uploads at `/upload`

## Deploy

```sh
shipd deploy fchatrelay      # or any subdomain you like
```

Then, in the fChat client (Settings → Relays), add:

```
wss://fchatrelay.<your-domain>/ws/
```

Shipd's edge terminates TLS, so clients always use `wss://` — do not set
`-tls-cert`/`-tls-key` in this deployment (they're for standalone use).

### Configuration via `.shipd.env`

Copy `.shipd.env.example` to `.shipd.env` (gitignored), edit, deploy:

| Env var | Flag equivalent | Default | Purpose |
|---|---|---|---|
| `PORT` | `-addr :$PORT` | `8080` | Listen port (shipd usually sets the routing port itself) |
| `FCHAT_ADDR` | `-addr` | — | Full listen address, overrides `PORT` |
| `FCHAT_DB` / `DB_PATH` | `-db` | `/data/relay.db` if `/data` exists, else `relay.db` | SQLite path |
| `FCHAT_USAGE_KEY` | `-usage-key` | *(empty = open access)* | Require this key from clients — **set this for a public relay** |
| `FCHAT_ALLOWED_ORIGINS` | `-allowed-origins` | *(empty = allow all)* | Comma-separated browser origins, e.g. your fchat-web URL |
| `FCHAT_MAX_MSG_AGE` | `-max-msg-age` | `168h` | Evict messages older than this |
| `FCHAT_MSG_RATE` | `-msg-rate` | `1.0` | Messages/second per client |
| `FCHAT_MSG_BURST` | `-msg-burst` | `10` | Burst allowance per client |
| `FCHAT_MAX_CONNS` | `-max-conns` | `0` (unlimited) | Max concurrent connections |
| `FCHAT_TRUSTED_PROXIES` | `-trusted-proxies` | `0` | Trusted reverse proxies (enables `X-Forwarded-For`) |
| `FCHAT_TLS_CERT` / `FCHAT_TLS_KEY` | `-tls-cert` / `-tls-key` | — | Standalone TLS only; shipd terminates TLS at the edge |

Shipd probes `GET /` before promoting a new container and rolls back on
failure, so a broken config (e.g. malformed `FCHAT_MSG_RATE`) fails the
deploy instead of taking the live relay down.

> **Public-relay warning:** with no usage key and no origin restriction,
> anyone can connect, store messages, and use `/upload`. Set
> `FCHAT_USAGE_KEY` and `FCHAT_ALLOWED_ORIGINS=https://<your-fchat-web-origin>`
> before exposing this beyond your own users.

## Local development

```sh
go build -o fchat-relay .
./fchat-relay -addr :8080 -db relay.db     # flags work exactly as upstream
go test ./...                              # relay package tests
```

Environment variables work locally too, e.g.
`PORT=9000 FCHAT_USAGE_KEY=secret ./fchat-relay`.

## Updating

This repo carries a copy of the fChat relay. Re-copy `relay/` from
`plainskill/fChat` when upstream changes, then re-apply the module rename
(`go.mod` → `github.com/plainskill/fchat-relay-shipd`, import in
`main.go`) and keep this repo's env-aware `main.go`. Push and redeploy;
the database in `/data` is preserved across redeploys.

License: AGPL-3.0-or-later (see `LICENSE`), same as fChat.
