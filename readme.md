# auth-gateway

An authentication service in Go. Browser clients get a session cookie, API clients get a JWT pair. Roles are checked with Casbin. The gateway talks to a separate token service over gRPC with mutual TLS.

## Layout

- `cmd/gateway` - HTTP API
- `cmd/tokensvc` - gRPC service that issues and rotates tokens
- `cmd/genkey`, `cmd/gencerts` - generate the JWT signing key and development certificates
- `migrations/` - goose migrations for both databases
- `deploy/` - Dockerfiles and the Postgres init script

## Security

- Passwords: argon2id, 8–128 bytes.
- Login: rate limited per IP and per email. Same 401 for wrong email or password.
- Sessions: random IDs, stored hashed in Redis, rotated on login.
- Refresh tokens: one-time use, reuse revokes the whole family.
- GitHub login: one-time state and PKCE. Unverified emails are rejected, and existing local accounts are never linked automatically.
- Cookies: HttpOnly and SameSite=Lax. Cross-site requests are rejected.
- gateway - tokensvc: mutual TLS, certificates signed by the project CA.
- Postgres: the app runs as a role without schema rights.
- Containers run as non-root, and secrets are not baked into images.

## Running locally

You need Docker with Compose. Go 1.26 is needed only to generate keys and certificates and to run tests.

```powershell
copy .env.example .env
go run ./cmd/genkey
go run ./cmd/gencerts
docker compose up -d --build
curl.exe http://localhost:8080/healthz
```

Edit `.env` before the first start. The admin account is created from `GATEWAY_ADMIN_EMAIL` and `GATEWAY_ADMIN_PASSWORD` on the first run.

Only the gateway is published, on `127.0.0.1:8080`. Postgres, Redis and the gRPC port stay inside the Compose network.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/auth/register` | Create a user with email and password |
| POST | `/auth/login` | Log in, sets the `sid` session cookie |
| POST | `/auth/logout` | End the current session |
| POST | `/auth/logout-all` | End all sessions of the current user |
| GET | `/auth/me` | Current user (session required) |
| POST | `/auth/token` | Log in and get an access and refresh token pair |
| POST | `/auth/refresh` | Rotate a refresh token |
| GET | `/auth/github/login` | Start GitHub OAuth (needs GitHub variables in `.env`) |
| GET | `/auth/github/callback` | GitHub OAuth callback |
| PATCH | `/admin/users/:id/role` | Change a user's role (admin only) |
| GET | `/healthz` | Health check |

## Examples

```powershell
# register
curl.exe -X POST http://localhost:8080/auth/register -H "Content-Type: application/json" --data-raw "{\"email\":\"me@example.com\",\"password\":\"correct horse battery\"}"

# log in with a session cookie
curl.exe -c cookies.txt -X POST http://localhost:8080/auth/login -H "Content-Type: application/json" --data-raw "{\"email\":\"me@example.com\",\"password\":\"correct horse battery\"}"
curl.exe -b cookies.txt http://localhost:8080/auth/me

# get a token pair
curl.exe -X POST http://localhost:8080/auth/token -H "Content-Type: application/json" --data-raw "{\"email\":\"me@example.com\",\"password\":\"correct horse battery\"}"

# rotate the refresh token
curl.exe -X POST http://localhost:8080/auth/refresh -H "Content-Type: application/json" --data-raw "{\"refresh_token\":\"PUT_REFRESH_TOKEN_HERE\"}"
```

Each refresh token can be used once. If an old one is used again, the whole family of tokens is revoked and the user has to log in again.

## Tests

```powershell
go test ./...
```

Integration tests start Postgres in a container through testcontainers, so Docker must be running. On Windows with Docker Desktop, set this before running the tests:

```powershell
$env:TESTCONTAINERS_RYUK_DISABLED = "true"
```