# Tokens and connections

Manage user-approved grants, understand refresh-token rotation and replay detection, listen for lifecycle events and prune expired OAuth records.

## Tokens

Each approval reuses an active grant only when the account, client and exact scope set match. Approving a different scope set creates a separate grant.

- **Authorization codes** live 5 minutes (`MCP_OAUTH_CODE_TTL`) and are single use. Any exchange failure on a bounded code (expired, wrong or oversized PKCE verifier, wrong redirect URI) spends the code. A second use revokes every token issued from that code (including rotated descendants), and expired codes remain retained until no token rows reference them.
- **Access tokens** live 1 hour (`MCP_OAUTH_ACCESS_TTL`).
- **Refresh tokens** live 180 days from issue (`MCP_OAUTH_REFRESH_DAYS`) and rotate on every refresh.

Issued tokens carry prefixes (`mcp_at_`, `mcp_rt_`, `mcp_ac_`, configurable via `MCP_OAUTH_TOKEN_PREFIX`) so secret scanners recognize them. Only lowercase SHA-256 hex digests are persisted.

When an authorization request omits `scope` or sends an empty string, the approval grants the default scope plus `offline_access`. An explicit scope list grants `offline_access` only when requested. Token responses include `refresh_token` only when the grant includes `offline_access`.

## Refresh rotation

Each refresh issues a fresh token pair and marks the presented refresh token rotated. Omit `scope` or request the grant's full approved scope set (in any order); wider or narrower scope requests fail with `400 invalid_scope`.

If a rotated refresh token is presented again:

- **at or after its expiry:** rejected with `400 invalid_grant` without revoking the grant;
- **before expiry, within `MCP_OAUTH_REFRESH_GRACE` (120 seconds) while its successor is still unused:** treated as a retried refresh whose response was lost; revokes the unused successor and returns a fresh token pair;
- **before expiry in all other cases:** treated as token replay; revokes the entire grant and dispatches `RefreshTokenReplayed` and `GrantRevoked{Reason: ReasonReplay}`.

## Revocation endpoint

`POST /oauth/revoke` requires form fields `client_id` (non-blank) and `token`. Missing fields return `400 invalid_request`. A live access or refresh token owned by that client revokes the entire grant and returns `200 {}`. Unknown, expired, revoked or other clients' tokens also return `200 {}` and leave grants untouched. The endpoint enforces its own per-IP `MCP_OAUTH_TOKENS_PER_MINUTE` rate limit.

## Connected apps UI

```go
func listConnections(r *web.Request) *web.Response {
	user := auth.User[User](r)
	connections, err := laravelmcpoauth.Connections(r, user)
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(connections)
}

func disconnectApp(r *web.Request) *web.Response {
	user := auth.User[User](r)
	if _, err := laravelmcpoauth.Revoke(r, r.PathValue("grant"), user); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}
```

Each `laravelmcpoauth.Connection` carries `ID`, `AppName`, `Family`, `Scopes`, `Verified`, `CreatedAt`, `LastUsedAt` and `RevokedAt`. `Verified` is `true` only when every current callback on the registration uses HTTPS and verifies as the same known client. Revoked grants remain visible for `MCP_OAUTH_RETENTION_DAYS` (90 days).

On password change, account suspension or account deletion, revoke every active grant for the user:

```go
if _, err := laravelmcpoauth.RevokeAll(ctx, user); err != nil {
	return err
}
```

## Events and hooks

| Event | When dispatched |
| --- | --- |
| `GrantCreated{GrantID}` | After a new grant commits |
| `GrantRevoked{GrantID, Reason}` | After a grant is revoked (`ReasonUser`, `ReasonReplay`, `ReasonPrune`, `ReasonApplication`) |
| `RefreshTokenReplayed{GrantID, TokenID}` | After refresh replay revokes a grant |

All events dispatch via `db.AfterCommit` and `event.Dispatch`, carrying IDs only (never tokens or hashes). Listen with `laravel.Listen`:

```go
laravel.Listen(func(ctx context.Context, e laravelmcpoauth.RefreshTokenReplayed) error {
	slog.WarnContext(ctx, "refresh token replayed", "grant_id", e.GrantID, "token_id", e.TokenID)
	return nil
})
```

To run custom logic right after an approval commits (including reused grants), pass `WithOnGrant`:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithOnGrant(func(ctx context.Context, grant laravelmcpoauth.Grant) error {
		return nil
	}),
)
```

## Pruning

`mcp-oauth:prune` runs daily when `MCP_OAUTH_SCHEDULE_PRUNE=true`. It deletes in bounded batches:

- expired pending requests, and expired authorization codes no longer referenced by any token row;
- token rows 30 days after both access and refresh expiry;
- revoked grants older than `MCP_OAUTH_RETENTION_DAYS`;
- unused DCR clients older than 30 days;
- unused CIMD clients and invalidation markers whose `metadata_fetched_at` is older than `MCP_OAUTH_METADATA_CACHE_HOURS + MCP_OAUTH_METADATA_MAX_STALE_HOURS`.

Active grants, retained revoked grants and unexpired pending requests keep their client registrations.
