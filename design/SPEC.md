# laravel-go-mcp-oauth: specification

The authority on what `laravel-go-mcp-oauth` does. Change it in the same pull request as the behaviour.

## Purpose

MCP clients (Claude, ChatGPT, Cursor, VS Code, Codex, Gemini CLI, MCP Inspector) sign in to a remote MCP
server with OAuth 2.1. This module gives a Go or Laravel for Go application the authorization server and the
route middleware for that:

- discovery metadata (RFC 9728, RFC 8414);
- client registration with Client ID Metadata Documents (CIMD) and dynamic registration (DCR, RFC 7591);
- the authorization endpoint with an approval page that uses the application's own sign-in;
- the token endpoint with PKCE S256, refresh-token rotation and replay detection;
- revocation (RFC 7009), resource indicators (RFC 8707) and the `iss` parameter (RFC 9207);
- `laravelmcpoauth.Authenticate`, middleware that protects an MCP route and answers with the challenge
  clients discover the server from;
- opt-in support for application-managed personal access tokens alongside OAuth tokens;
- a connections API, events, commands and test helpers.

It is for applications that serve an MCP endpoint and want people to connect it to their AI assistant
with a sign-in and an approval click, instead of pasting an API key.

## Packages

The repository ships one Go module, `github.com/bowerbird-si/laravel-go-mcp-oauth`, with two packages:

- **`mcpoauth`** (root package): framework-free OAuth 2.1 protocol rules and SSRF-safe CIMD document
  fetcher (PKCE S256, redirect URIs, CIMD and DCR validation, scopes, resource indicators, discovery
  metadata, `WWW-Authenticate` challenges, JSON-RPC guest-method detection, client identity and
  lookalike detection, opaque secrets and digests, personal access token header parsing, and ULID
  generation). Imports no `go.laravel.com` packages and builds cleanly on 32-bit `GOARCH=386`.
- **`laravelmcpoauth`** (`./laravelmcpoauth`): Laravel for Go (`go.laravel.com` v0.3.0) adapter
  implementing `laravel.Package`, writer-backed SQL store (PostgreSQL, MySQL/MariaDB, SQLite),
  migrations, HTTP endpoints, overridable `html/template` views, `Authenticate` middleware, `Tokens`
  request guard for `auth.Via`, connections and revocation helpers, events, CLI commands, daily prune
  schedule, and test fixtures.

## Public API

### Install (`laravelmcpoauth`)

```go
laravel.Options{
    Packages: []laravel.Package{
        laravelmcpoauth.New[models.User](),
    },
}
```

Running the application's migrations creates the five OAuth tables (see Storage). The package registers
the routes, views (`mcp-oauth::approve` and `mcp-oauth::problem`), migrations, commands
(`mcp-oauth:prune`, `mcp-oauth:clients`) and a daily prune schedule.

`laravelmcpoauth.New[U]` accepts functional options, all optional:

- `WithConfig(func(*Config))`: adjust config after `MCP_OAUTH_*` environment variables are read.
- `WithCanApprove(func(ctx context.Context, user *U) (bool, error))`: who may approve connections.
- `WithCanUse(func(ctx context.Context, user *U) (bool, error))`: checked on every protected MCP request.
- `WithRegisterURL(url string)`: where a guest on the approval page creates an account.
- `WithOnGrant(func(ctx context.Context, grant Grant) error)`: called after an approval commits.
- `WithPersonalAccessTokens(prefix string, resolve PersonalAccessTokenResolver[U])`: opt in to
  application-managed personal access tokens on MCP routes.
- `WithKnownClient(client mcpoauth.KnownClient)`: add trusted client definitions.
- `WithDocuments(fetcher mcpoauth.DocumentFetcher)`: override the CIMD fetcher (`*mcpoauth.FakeDocuments`
  is rejected outside `APP_ENV=testing`; in `APP_ENV=testing`, defaults to `*mcpoauth.FakeDocuments`).
- `WithUserDisplay(func(user *U) UserDisplay)`: name and email displayed on the approval page.
- `WithScopeLabel(scope, label string)`: approval page wording per scope.
- `WithProtectName(name string)`: extra brand names an unreviewed app may not imitate.
- `WithIntegerUserIDs()`: bind `user_id` as a signed 64-bit integer for application-owned tables
  (requires `Migrations: false`).
- `WithUsers(users auth.Users[U])`: custom user provider (defaults to `auth.ModelUsers[U]{}`).

### Protect the MCP route

```go
route.Middleware(
    laravelmcpoauth.Authenticate[models.User](
        laravelmcpoauth.AllowGuestMethods("server/discover"),
        laravelmcpoauth.RequireScopes("mcp"),
    ),
).Group(func(route *routing.Router) {
    route.Any("/mcp", mcpHandler)
})
```

`Authenticate[U]`:

1. answers `OPTIONS` with 204, `Allow: GET, POST, DELETE, OPTIONS` and `Vary: Origin`. For an allowed
   `Origin` it echoes the origin and returns `Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS`,
   `Access-Control-Allow-Headers: authorization, content-type, mcp-protocol-version, mcp-session-id, last-event-id`,
   and `Access-Control-Max-Age: 600`;
2. refuses (403 `invalid_origin`) a request whose `Origin` header is present and isn't `APP_URL`'s origin
   or one of `AllowedOrigins(...)`, against DNS rebinding; requests without `Origin` (native clients) pass.
   For non-`OPTIONS` requests with an allowed `Origin`, attaches `Access-Control-Allow-Origin`,
   `Vary: Origin` and `Access-Control-Expose-Headers: WWW-Authenticate, Mcp-Session-Id` to all responses
   (OAuth errors, guest responses and authenticated responses);
3. reads the body within the request body limit, preserving the original body bytes for the downstream
   handler. A guest method runs only for a `POST` with a single `Content-Type: application/json` header
   (parameters allowed) and one valid-UTF-8 JSON-RPC 2.0 object with no duplicate top-level keys, no
   case-variant envelope fields (`jsonrpc`, `method`, `params`, `id`), valid `params`/`id` types when
   present, and a listed `method`;
4. otherwise extracts a bounded, nonempty bearer from a single `Authorization` field. OAuth tokens are
   hashed and checked against the grant on the **writer** connection. If the application opted in to
   personal access tokens, a matching prefix goes only to its resolver after strict raw header validation;
5. refuses an expired or revoked token, a revoked grant, a user the `can_use` hook refuses, and a token
   without the required scopes;
6. attaches the `McpGrant` and checked user to the request context (also calling `auth.WithUser`, so
   `auth.User[U](r)` works alongside `laravelmcpoauth.UserFrom[U](r)` and `laravelmcpoauth.GrantFrom(r)`),
   records `last_used_at` at most every five minutes for OAuth tokens, and runs the route.

Answers:

| Case | Status | `WWW-Authenticate` |
| --- | --- | --- |
| No token | 401 | `Bearer resource_metadata="<url>", scope="<scopes>"` |
| Invalid, expired or revoked token | 401 | the same, plus `error="invalid_token", error_description="…"` |
| Token without a required scope | 403 | `Bearer error="insufficient_scope", scope="<missing>", resource_metadata="<url>"` |
| The token store or personal access token verifier is unavailable | 503 | none; `Retry-After: 5` |

Every answer carries `Cache-Control: no-store` and a JSON body `{"error": "...", "error_description": "..."}`.
A 401 without a token has no `error` attribute in the header (RFC 6750 §3.1). The 401 challenge advertises
the route's required scopes when set. Otherwise it advertises only the default scope, the first configured
scope. It appends `offline_access` and lists each scope once. Quoted strings in the header are escaped.

### Personal access tokens

`WithPersonalAccessTokens` takes an ASCII prefix and a resolver function. At registration, neither the PAT
prefix nor `TokenPrefix` may start with the other. Both `Authenticate` and `Tokens` route matching
credentials to the resolver without querying the OAuth store. Both require a case-insensitive `Bearer`
scheme, exactly one ASCII space, and an RFC 6750 `b64token` in the raw field. The callback receives a
redacting `mcpoauth.Secret` and returns a user, non-secret record ID and scopes in
`PersonalAccessToken[U]`. A miss rejects the credential and an error becomes a generic 503. The usual
`can_use` hook runs after the resolver. The application owns the lifecycle of these credentials.

The middleware validates and enforces the resolved scopes before inserting `McpGrant` and the user.
Personal access grants expose their record ID and empty OAuth client fields.
`McpGrant.IsPersonalAccessToken()` identifies the grant source.

### Request guard (`Tokens`)

`laravelmcpoauth.Tokens[U]()` returns a `func(r *web.Request) (*U, error)` for `auth.Via(...)` on routes
that have no guest methods or OAuth challenge requirements. Missing or invalid credentials return `nil, nil`,
which yields Laravel's standard unauthenticated response. An unavailable store or resolver returns a
`503 Service Unavailable` error carrying `Retry-After: 5` and `Cache-Control: no-store`.

### Connections, revocation and pruning

```go
connections, err := laravelmcpoauth.Connections(ctx, &user)
revoked, err := laravelmcpoauth.Revoke(ctx, grantID, &user)
count, err := laravelmcpoauth.RevokeAll(ctx, &user)
```

Commands:

- `mcp-oauth:prune` runs daily when `SchedulePrune` is true. It removes expired pending requests, expired
  authorization codes that are no longer referenced by any token row, tokens 30 days after expiry, and
  revoked grants after `RetentionDays`. It removes unused DCR clients after 30 days and unused CIMD
  registrations and invalidation markers once their metadata is older than
  `MetadataCacheHours + MetadataMaxStaleHours`. An active or retained revoked grant or an unexpired
  pending approval keeps its client row. Pruning rechecks dependencies under lock before deleting.
- `mcp-oauth:clients`: prints a table of clients: ID, Name, Family, Registration, Grants, Last used.

### Events

`GrantCreated`, `GrantRevoked` (with `Reason`: `ReasonUser`, `ReasonReplay`, `ReasonPrune`,
`ReasonApplication`) and `RefreshTokenReplayed`. Dispatched after the database transaction commits via
`db.AfterCommit` and `event.Dispatch`. Payloads carry IDs, never tokens or hashes.

### Testing helpers

`laravelmcpoauth.Testing(ctx)` provides `TokenFor(user)`, `Client(registration, metadata)`,
`Pending(client, auth, state)`, `FakeMetadata(url, document)` and `AssertRevoked(grantID)`.

## Endpoints

| Route | Group | Notes |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` and `…/oauth-protected-resource{resource_path}` | bare | RFC 9728; `Cache-Control: public, max-age=300`; CORS `*` |
| `GET /.well-known/oauth-authorization-server` | bare | RFC 8414; same caching and CORS |
| `POST /oauth/register` | bare | Only when DCR is on |
| `GET /oauth/authorize` | `web` | Validates the request, stores a pending approval, redirects to it |
| `GET`, `POST /oauth/authorize/{pending}` | `web` | The approval page and the decision |
| `GET /oauth/authorize/{pending}/continue` | `web` + `auth.Authenticate` | Saves intended URL, sends guest to login, returns to approval page |
| `POST /oauth/token` | bare | `authorization_code` and `refresh_token` |
| `POST /oauth/revoke` | bare | RFC 7009. Requires `client_id` and `token` and uses a per-address rate limit |

Every advertised URL is built from `APP_URL` and config, never from the request's `Host` or
`X-Forwarded-*` headers.

### Clients

- **CIMD.** A `client_id` that is an HTTPS URL with a non-root path on port 443 (no query or fragment,
  <= 512 bytes) is a metadata document. The document's `client_id` must equal the URL. It is fetched by
  the SSRF-safe fetcher and cached for `MetadataCacheHours`. After a transient failure (timeout,
  connection error, 5xx), a cached copy with callbacks can stand in if it is younger than
  `MetadataMaxStaleHours` when the fallback is chosen. A 4xx answer, an invalid document or the removal
  of a previously registered callback writes an invalidation marker with an empty `redirect_uris` array
  and a new `metadata_fetched_at` timestamp, even on a first fetch. Client resolution refuses the marker
  and retries after `MetadataCacheHours`. Invalidation takes precedence over concurrent successful fetches.
  On conflict between concurrent positive fetches, the transaction locks the row and keeps only callbacks
  present in both versions (exact string equality, preserving stored order), advancing
  `metadata_fetched_at` by at least one tick; an empty intersection becomes an invalidation marker, and an
  existing marker stays unchanged. A 15-second cache lock deduplicates refreshes when the cache store
  supports exclusion.
- **DCR.** `POST /oauth/register` with `application/json`. Accepted: `client_name`, `redirect_uris` (1 to 10),
  `grant_types` (only `authorization_code` and `refresh_token`), `response_types` (only `code`),
  `token_endpoint_auth_method` (any value is answered as `none`), `client_uri`, `logo_uri`, `scope`,
  `application_type`. Answers `201` with registered metadata, `client_id` with configured prefix, and
  `token_endpoint_auth_method: "none"`.
- **Redirect URIs.** HTTPS, loopback HTTP (`127.0.0.1`, `[::1]` or `localhost`, any port) or private-use
  schemes (`cursor://…`). Refused: `javascript:`, `data:`, `file:`, `vbscript:`, `about:`, `blob:`, `ftp:`,
  `ws:`, `wss:`, `intent:`, `view-source:`, non-loopback `http:`, fragments, userinfo, backslashes,
  dot-segments (literal or percent-encoded), encoded slashes (`%2f`/`%5c`), control characters,
  non-numeric ports, > 1024 bytes, and queries carrying `code`, `state`, `iss` or `error`. Matching is
  exact, except loopback HTTP matches on any port.
- **Known clients.** Built-in list identifies Claude, Claude Code, ChatGPT, Codex, Cursor, VS Code,
  Gemini CLI and MCP Inspector by CIMD URL or redirect URI.

### Authorize, Approval Page, Token and Revoke

- Exact parity with `laravel-rust-mcp-oauth` 0.3.0:
  - Pre-trust errors render `mcp-oauth::problem` (never redirect); post-trust errors redirect with
    `error`, `error_description`, `state` and `iss`.
  - Approval page sends `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`,
    `Cache-Control: private, no-store` and `Referrer-Policy: same-origin`.
  - Approval and denial redirects send `Referrer-Policy: no-referrer` and `Cache-Control: private, no-store`.
  - Decision transaction rechecks that the selected callback is still registered before issuing a code or
    redirecting a denial; if removed, shows the problem page.
  - Token exchange claims authorization codes atomically on first use; any subsequent failure leaves the
    code spent; a second use revokes every token issued from it; checks client, redirect URI, PKCE S256
    verifier, resource, scope set agreement with grant, and current callback registration.
  - Refresh rotation follows `active -> rotated (within grace window if successor unused) -> spent`,
    revoking the whole grant and emitting `RefreshTokenReplayed` on any other reuse of a live refresh
    token. Expired refresh tokens are rejected before replay detection. Refresh `scope` must be omitted,
    empty, or the exact approved set (in any order).
  - `POST /oauth/revoke` requires non-blank `client_id` and bounded `token`, uses its own per-address
    `TokensPerMinute` limit, revokes the whole grant for a live matching token owned by that client, and
    returns `200 {}` for unknown, expired, revoked or other clients' tokens.

## Configuration

| Field | Env | Default | What it sets |
| --- | --- | --- | --- |
| `ResourcePath` | `MCP_OAUTH_RESOURCE_PATH` | `/mcp` | With `APP_URL`, the resource identifier |
| `RoutePrefix` | `MCP_OAUTH_ROUTE_PREFIX` | `/oauth` | Where register, authorize, token and revoke live |
| `Scopes` | `MCP_OAUTH_SCOPES` | `mcp` | Space-separated RFC 6749 scope tokens; first is default; `offline_access` always offered |
| `DynamicRegistration` | `MCP_OAUTH_DCR` | `true` | Whether DCR is on |
| `ClientMetadataDocuments` | `MCP_OAUTH_CIMD` | `true` | Whether CIMD is on |
| `AccessTokenTTLSeconds` | `MCP_OAUTH_ACCESS_TTL` | `3600` | Access token lifetime in seconds |
| `RefreshTokenDays` | `MCP_OAUTH_REFRESH_DAYS` | `180` | Refresh token lifetime in days |
| `RefreshGraceSeconds` | `MCP_OAUTH_REFRESH_GRACE` | `120` | Refresh retry window in seconds |
| `CodeTTLSeconds` | `MCP_OAUTH_CODE_TTL` | `300` | Authorization code lifetime in seconds |
| `PendingTTLSeconds` | `MCP_OAUTH_PENDING_TTL` | `1800` | Pending approval lifetime in seconds |
| `MetadataCacheHours` | `MCP_OAUTH_METADATA_CACHE_HOURS` | `24` | Fresh CIMD cache lifetime |
| `MetadataMaxStaleHours` | `MCP_OAUTH_METADATA_MAX_STALE_HOURS` | `168` | Maximum stale fallback age |
| `RetentionDays` | `MCP_OAUTH_RETENTION_DAYS` | `90` | Revoked grants retention |
| `TokenPrefix` | `MCP_OAUTH_TOKEN_PREFIX` | `mcp_` | Gives `mcp_at_`, `mcp_rt_`, `mcp_ac_` |
| `ClientIDPrefix` | `MCP_OAUTH_CLIENT_ID_PREFIX` | `mcp_c_` | DCR client IDs |
| `TablePrefix` | `MCP_OAUTH_TABLE_PREFIX` | `mcp_` | Prefix for the five tables |
| `Migrations` | `MCP_OAUTH_MIGRATIONS` | `true` | `false` when another application owns the tables |
| `SchedulePrune` | `MCP_OAUTH_SCHEDULE_PRUNE` | `true` | `false` when another application prunes shared tables |
| `AuthorizationsPerHour` | `MCP_OAUTH_AUTHORIZATIONS_PER_HOUR` | `60` | Per address |
| `RegistrationsPerHour` | `MCP_OAUTH_REGISTRATIONS_PER_HOUR` | `30` | Per address |
| `TokensPerMinute` | `MCP_OAUTH_TOKENS_PER_MINUTE` | `60` | Per address, independent for token and revoke |
| `ApprovalsPerHour` | `MCP_OAUTH_APPROVALS_PER_HOUR` | `10` | Per account |
| `UnauthorizedMessage` | `MCP_OAUTH_UNAUTHORIZED_MESSAGE` | `Connect your account to use this server.` | 401 `error_description` |

Registration refuses to start with a non-HTTPS `APP_URL` outside `local` and `testing`.

## Storage

Five tables, names prefixed with `TablePrefix`: `oauth_clients`, `grants`, `authorization_requests`,
`authorization_codes` and `tokens`. The column layout, token digests, rotation links and revocation
semantics match `laravel-rust-mcp-oauth` so Rust and Go applications serving the same resource can
share tables, provided scheduled pruning preserves authorization codes still referenced by active
tokens (as `laravel-go-mcp-oauth`'s pruner does). Automated CI verifies SQLite, PostgreSQL, MySQL 8
and an external-writer SQLite shared-schema fixture. The [optional integration test](../docs/existing-tables.md#check-both-adapters-on-sqlite)
runs the Rust and Go adapters against the same SQLite database. MariaDB is opt-in via `TEST_MARIADB_URL`.

- Only SHA-256 hex digests of codes and tokens are stored.
- PostgreSQL and MySQL/MariaDB use `LockForUpdate()` inside transactions; SQLite uses `_txlock=immediate`
  and writer transactions.
- MySQL tables use `utf8mb4` / `utf8mb4_0900_bin`; MariaDB tables use `utf8mb4` / `utf8mb4_nopad_bin`
  for byte-exact comparisons including trailing spaces.
- Decoded UTC timestamps are compared in Go for credential checks, usage throttling, CIMD reconciliation
  and pruning, handling mixed SQLite timestamp formats. Invalid UTF-8 in SQLite text columns is rejected.

## Behaviour at the edges

- **CIMD fetching.** HTTPS on port 443 only, no userinfo, no local names (`localhost`, `*.local`,
  `*.internal`, `*.home.arpa`). DNS resolution checks every IP against non-public ranges (private,
  loopback, link-local, CGNAT, benchmarking, documentation, multicast, broadcast, 6to4, NAT64, Teredo,
  IPv4-mapped non-public) and dials the checked address directly (no DNS rebinding). No redirects, no
  environment proxy, no cookies, no response compression, no keep-alive reuse, 5-second timeout, 10 KB
  cap enforced on both `Content-Length` and streaming body, first non-whitespace byte must be `{`.
- **Lengths.** Oversized tokens, codes, client IDs and state are rejected before hashing or database
  queries. At `/oauth/token`, a bounded authorization code is still claimed atomically before rejecting
  an oversized `code_verifier` (> 128 bytes) without hashing it, so first-use spending and replay
  revocation apply consistently. Optional `client_uri` and `logo_uri` links longer than 512 bytes are
  omitted, and the configured resource URL must fit within 512 bytes.
- **Outages.** Store or PAT resolver errors return 503 with `Retry-After: 5`, never 401.
- **Concurrency.** Competing refreshes, approvals and code exchanges are serialized on SQLite,
  PostgreSQL and MySQL so exactly one succeeds.
- **Logging.** `mcpoauth.Secret`, `mcpoauth.Digest`, `TestingTokens` and personal access `McpGrant`
  redact sensitive values in `String` / `GoString`.

## Out of scope

- An MCP server, MCP Apps or MCP client SDK.
- Confidential OAuth clients, `private_key_jwt`, client credentials, JWT access tokens, OIDC `id_token`,
  userinfo or introspection.
- Remembered consent (every connection requires user approval).
- Application sign-in and user registration flows.

## Borrowed behaviour

- The [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
  revision 2026-07-28.
- The public flow and naming of [`laravel/mcp`](https://github.com/laravel/mcp)'s `Mcp::oauthRoutes()`
  with [Laravel Passport](https://github.com/laravel/passport) (both MIT).
- RFC 6749, RFC 6750, RFC 7009, RFC 7591, RFC 7636, RFC 8414, RFC 8707, RFC 9207, RFC 9700 and RFC 9728.
- Design and conformance vectors shared with the Rust twin,
  [`laravel-rust-mcp-oauth`](https://github.com/bowerbird-si/laravel-rust-mcp-oauth).
