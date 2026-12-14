# Troubleshooting

Diagnose startup validation errors, `401`/`403`/`503` responses, missing refresh tokens, guest context panics and CIMD fetch rejections.

## Startup and configuration errors

| Symptom | Cause | Fix |
| --- | --- | --- |
| App refuses to start outside `local`/`testing` | `APP_URL` is plain HTTP, missing a host, or includes credentials, query or fragment | Set `APP_URL` to a clean `https://` origin (plus optional base path) in staging and production |
| Configuration error on prefixes or lifetimes | Non-positive TTL, negative rate limit, invalid character in `TokenPrefix`/`ClientIDPrefix`, or invalid/too-long `TablePrefix` | Use positive lifetimes, non-negative limits, ASCII `[A-Za-z0-9_-]` prefixes and a SQL identifier prefix keeping full table names within 63 bytes |
| `WithIntegerUserIDs requires Migrations=false` | Integer user IDs enabled while bundled migrations are still on | Set `MCP_OAUTH_MIGRATIONS=false` and manage the schema with application-owned migrations |
| `FakeDocuments requires APP_ENV=testing` | `*mcpoauth.FakeDocuments` passed to `WithDocuments` outside `APP_ENV=testing` | Pass `FakeDocuments` only in tests; production uses `mcpoauth.NewHTTPDocuments()` |
| Personal access token registration error | PAT prefix is empty, uses invalid characters, overlaps `TokenPrefix` (either starts with the other), or resolver is `nil` | Choose a disjoint ASCII prefix (for example `pat_` alongside `mcp_`) and supply a non-nil resolver |

## HTTP responses from `/mcp` and `/oauth/*`

| Status / Error | Meaning | What to check |
| --- | --- | --- |
| `401 unauthorized` with `WWW-Authenticate` | Missing bearer token, or a guest method used a non-POST verb, wrong/repeated `Content-Type` or invalid JSON-RPC 2.0 body | Guest methods only bypass auth for a single valid-UTF-8 JSON-RPC 2.0 object in an `application/json` `POST` |
| `401 invalid_token` | Token is unknown, expired, revoked, rejected by `WithCanUse`, or failed strict RFC 6750 bearer syntax on the PAT path | Check `WithCanUse`, `MCP_OAUTH_ACCESS_TTL`, and PAT header formatting (`Bearer <b64token>` with one space) |
| `403 insufficient_scope` | Token is valid but lacks one or more scopes required by `RequireScopes(...)` | Verify `MCP_OAUTH_SCOPES` includes the scope and that the assistant requested it during authorization |
| `403 invalid_origin` | Browser sent an `Origin` header other than `APP_URL`'s origin or `AllowedOrigins(...)` | Add trusted browser origins via `laravelmcpoauth.AllowedOrigins(...)` |
| Panic from `MustGrant(r)` | Called on a route without `Authenticate`, or on a guest-method request | Use `GrantFrom(r)` and check `ok` on routes that allow guest methods |
| `503 temporarily_unavailable` with `Retry-After: 5` | Database, user provider or personal access token resolver returned an error | Check database health, user provider queries and PAT resolver logs |
| `400 invalid_grant` on `/oauth/token` | Code already spent, PKCE verifier mismatch, expired refresh token, or replayed live refresh token | Codes are spent on first exchange attempt; replaying a code or live old refresh token outside `MCP_OAUTH_REFRESH_GRACE` revokes tokens/grants |
| `400 invalid_scope` on refresh | Client requested a narrower or wider scope set on `grant_type=refresh_token` | Omit `scope` or send the grant's full approved scope set |

## Common pitfalls

### Assistants do not receive a refresh token

When `/oauth/authorize` omits `scope` or sends an empty value, the server grants the default scope plus `offline_access`. When an explicit `scope` list is sent, a refresh token is issued only if `offline_access` appears in that list.

### CIMD metadata fetch fails

`mcpoauth.HTTPDocuments` enforces HTTPS on port 443, public resolved IPs only, no redirects, no proxies, no cookies, a 5-second timeout, a 32 KiB header cap, a 10 KiB body cap, and exact `client_id` equality. In tests, use `laravelmcpoauth.Testing(ctx).FakeMetadata(...)` or `WithDocuments(mcpoauth.NewFakeDocuments())` instead of calling a local HTTP listener.

### `POST /oauth/register` returns `404`

Dynamic client registration is turned off when `MCP_OAUTH_DCR=false`. Re-enable it if clients without CIMD need to register.

### `POST /oauth/revoke` returns `200` for an unknown token

Per RFC 7009, unknown, expired, already-revoked and wrong-client tokens return `200 {}` so callers cannot probe token existence.

### Rate limit set to `0` blocks all requests

Setting any of `AuthorizationsPerHour`, `RegistrationsPerHour`, `TokensPerMinute` or `ApprovalsPerHour` to `0` blocks every request to that endpoint rather than disabling throttling.

## Next steps

- Review the security guarantees in [Security](security.md).
- See end-to-end setups in the [Cookbook](cookbook.md).
