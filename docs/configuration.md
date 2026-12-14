# Configuration

Reference for every `MCP_OAUTH_*` environment variable, `laravelmcpoauth.Config` field, `laravelmcpoauth.New` option and resource isolation rule.

Every setting has a working default. Configure values through `.env` or adjust `laravelmcpoauth.Config` in Go via `WithConfig`.

| Config field | Environment variable | Default | What it sets |
| --- | --- | --- | --- |
| `ResourcePath` | `MCP_OAUTH_RESOURCE_PATH` | `/mcp` | Path of your MCP route; with `APP_URL` forms the RFC 8707 resource identifier |
| `RoutePrefix` | `MCP_OAUTH_ROUTE_PREFIX` | `/oauth` | Base path for `register`, `authorize`, `token` and `revoke` |
| `Scopes` | `MCP_OAUTH_SCOPES` | `mcp` | Space-separated RFC 6749 scope tokens; first is default; `offline_access` is always offered |
| `DynamicRegistration` | `MCP_OAUTH_DCR` | `true` | Enables `POST /oauth/register` |
| `ClientMetadataDocuments` | `MCP_OAUTH_CIMD` | `true` | Enables Client ID Metadata Document resolution |
| `AccessTokenTTLSeconds` | `MCP_OAUTH_ACCESS_TTL` | `3600` | Access token lifetime in seconds |
| `RefreshTokenDays` | `MCP_OAUTH_REFRESH_DAYS` | `180` | Refresh token lifetime in days from issue |
| `RefreshGraceSeconds` | `MCP_OAUTH_REFRESH_GRACE` | `120` | Retry window in seconds for a rotated refresh token whose successor is unused |
| `CodeTTLSeconds` | `MCP_OAUTH_CODE_TTL` | `300` | Authorization code lifetime in seconds |
| `PendingTTLSeconds` | `MCP_OAUTH_PENDING_TTL` | `1800` | Pending approval lifetime in seconds |
| `MetadataCacheHours` | `MCP_OAUTH_METADATA_CACHE_HOURS` | `24` | Fresh CIMD metadata cache lifetime in hours |
| `MetadataMaxStaleHours` | `MCP_OAUTH_METADATA_MAX_STALE_HOURS` | `168` | Maximum stale fallback age in hours during refresh contention or transient errors |
| `RetentionDays` | `MCP_OAUTH_RETENTION_DAYS` | `90` | Days revoked grants remain visible in `Connections` before pruning |
| `TokenPrefix` | `MCP_OAUTH_TOKEN_PREFIX` | `mcp_` | Prefix for issued tokens (`mcp_at_`, `mcp_rt_`, `mcp_ac_`) |
| `ClientIDPrefix` | `MCP_OAUTH_CLIENT_ID_PREFIX` | `mcp_c_` | Prefix for dynamically registered client IDs |
| `TablePrefix` | `MCP_OAUTH_TABLE_PREFIX` | `mcp_` | Prefix for all five OAuth SQL tables (at most 63 bytes with `authorization_requests`) |
| `Migrations` | `MCP_OAUTH_MIGRATIONS` | `true` | Registers bundled migrations; set `false` when another app owns the schema |
| `SchedulePrune` | `MCP_OAUTH_SCHEDULE_PRUNE` | `true` | Schedules `mcp-oauth:prune` daily; set `false` when another app prunes shared tables |
| `AuthorizationsPerHour` | `MCP_OAUTH_AUTHORIZATIONS_PER_HOUR` | `60` | Per-IP authorization limit (checked before CIMD fetches) |
| `RegistrationsPerHour` | `MCP_OAUTH_REGISTRATIONS_PER_HOUR` | `30` | Per-IP dynamic registration limit |
| `TokensPerMinute` | `MCP_OAUTH_TOKENS_PER_MINUTE` | `60` | Per-IP limit applied independently to `/oauth/token` and `/oauth/revoke` |
| `ApprovalsPerHour` | `MCP_OAUTH_APPROVALS_PER_HOUR` | `10` | Per-account approval decision limit |
| `UnauthorizedMessage` | `MCP_OAUTH_UNAUTHORIZED_MESSAGE` | `Connect your account to use this server.` | `error_description` on 401 responses |

Application boot fails if any lifetime is non-positive, any rate limit is negative, a prefix contains unsafe characters or exceeds length limits, `Scopes` is empty or invalid, or `APP_URL` is not HTTPS outside `local` and `testing`.

## Package options

Pass functional options to `laravelmcpoauth.New[User](...)`:

| Option | What it does | Guide |
| --- | --- | --- |
| `WithConfig(fn)` | Modify `Config` after `MCP_OAUTH_*` environment variables load | [Configuration](configuration.md) |
| `WithCanApprove(fn)` | Control which accounts can approve connections | [The approval page](approval-page.md) |
| `WithCanUse(fn)` | Control whether an account's tokens work on each request | [Protecting routes](protecting-routes.md) |
| `WithPersonalAccessTokens(prefix, fn)` | Opt in to application-managed personal access tokens | [Cookbook](cookbook.md#accept-application-managed-personal-access-tokens) |
| `WithRegisterURL(url)` | Show a create-account link for guests on the approval page | [The approval page](approval-page.md) |
| `WithUserDisplay(fn)` | Supply the signed-in account's name and email | [The approval page](approval-page.md) |
| `WithScopeLabel(scope, label)` | Customize approval-page wording per scope | [The approval page](approval-page.md) |
| `WithProtectName(name)` | Add a brand name to lookalike detection | [The approval page](approval-page.md) |
| `WithKnownClient(client)` | Add a trusted CIMD or redirect-based client | [Clients](clients.md) |
| `WithOnGrant(fn)` | Run a callback after an approval commits | [Tokens and connections](tokens-and-connections.md) |
| `WithIntegerUserIDs()` | Bind `user_id` as `int64` in app-owned tables (requires `Migrations: false`) | [Existing tables](existing-tables.md) |
| `WithUsers(provider)` | Supply a custom `auth.Users[U]` provider for OAuth bearer lookups (defaults to `auth.ModelUsers[U]{}`; browser sessions use `laravel.Options.Users`) | [Protecting routes](protecting-routes.md) |
| `WithDocuments(fetcher)` | Override the CIMD fetcher (`*mcpoauth.FakeDocuments` requires `APP_ENV=testing`) | [Testing](testing.md) |

## One resource per table set

Each set of five tables serves exactly one MCP resource (`APP_URL` + `ResourcePath`). Applications protecting distinct resources must use distinct `TablePrefix` values. Only implementations serving the same resource may [share tables](existing-tables.md).

Changing `ResourcePath` while keeping the same `TablePrefix` leaves existing tokens valid. To end existing connections, call `laravelmcpoauth.RevokeAll` for each user.

## Dependencies

- Root package `mcpoauth`: Go standard library plus [`golang.org/x/text`](https://pkg.go.dev/golang.org/x/text) (`BSD-3-Clause`) for NFKC normalization in lookalike name folding.
- Adapter package `laravelmcpoauth`: [`go.laravel.com`](https://pkg.go.dev/go.laravel.com) `v0.3.0` (`MIT`) and its database/web packages.
