# Protecting routes

`laravelmcpoauth.Authenticate` checks bearer tokens, scopes, origins and guest methods on your MCP route and attaches `McpGrant` and the checked user to the request context.

## The middleware

```go
laravelmcpoauth.Authenticate[User](
	laravelmcpoauth.AllowGuestMethods("server/discover"),
	laravelmcpoauth.RequireScopes("mcp"),
	laravelmcpoauth.AllowedOrigins("https://inspector.example"),
)
```

For each request it:

1. answers `OPTIONS` with `204 No Content`, `Allow: GET, POST, DELETE, OPTIONS` and `Vary: Origin`. When an allowed `Origin` header is present, it echoes the origin and returns `Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS`, `Access-Control-Allow-Headers: authorization, content-type, mcp-protocol-version, mcp-session-id, last-event-id` and `Access-Control-Max-Age: 600`;
2. refuses (`403 invalid_origin`) any request whose `Origin` header is present and does not match `APP_URL`'s origin or `AllowedOrigins(...)`. Native clients send no `Origin` and pass. For non-`OPTIONS` requests with an allowed `Origin`, the middleware sets `Access-Control-Allow-Origin`, `Vary: Origin` and `Access-Control-Expose-Headers: WWW-Authenticate, Mcp-Session-Id` on every response (including `401`/`403` challenges) so browser clients can read discovery challenges;
3. buffers the body within the request's body limit while keeping the original bytes readable for the downstream handler. A guest method bypasses authentication only for a `POST` with a single `Content-Type: application/json` header (parameters allowed) and one valid-UTF-8 JSON-RPC 2.0 object with no duplicate top-level keys, no case-variant envelope keys (`jsonrpc`, `method`, `params`, `id`), valid `params`/`id` types and a listed `method`;
4. validates the bearer token (OAuth or opt-in personal access token), loads the user from the writer connection and runs `WithCanUse`;
5. checks every scope listed in `RequireScopes(...)`;
6. records `last_used_at` at most once every five minutes for OAuth tokens, attaches `McpGrant` and the user to the context (including `auth.WithUser`), and calls the next handler.

Scopes are checked before the MCP server runs so a missing scope produces an HTTP `403` challenge instead of being swallowed inside a JSON-RPC tool error.

## Responses

For both OAuth and personal access tokens, `Authenticate` returns JSON with `error` and `error_description` fields and `Cache-Control: no-store`.

| Case | Status | JSON `error` | `WWW-Authenticate` |
| --- | --- | --- | --- |
| No token | 401 | `unauthorized` | `Bearer resource_metadata="…", scope="mcp offline_access"` |
| Invalid, expired or revoked token, or rejected by `WithCanUse` | 401 | `invalid_token` | Same challenge plus `error="invalid_token", error_description="…"` |
| Missing required scope | 403 | `insufficient_scope` | `Bearer error="insufficient_scope", scope="<missing>", resource_metadata="…"` |
| OAuth store or personal access token resolver unavailable | 503 | `temporarily_unavailable` | None. Includes `Retry-After: 5` |

The 401 challenge lists the route's required scopes when set, or only the first configured scope otherwise, and always appends `offline_access` once. Set the 401 description with `MCP_OAUTH_UNAUTHORIZED_MESSAGE`.

## Reading the grant and user

```go
func mcpHandler(r *web.Request) *web.Response {
	user := laravelmcpoauth.UserFrom[User](r) // or auth.User[User](r)
	grant := laravelmcpoauth.MustGrant(r)

	return web.JSON(map[string]any{
		"user":     user.AuthIdentifier(),
		"grant_id": grant.ID,
		"family":   grant.ClientFamily,
		"write":    grant.Can("mcp:write"),
		"pat":      grant.IsPersonalAccessToken(),
	})
}
```

- `GrantFrom(r)` returns `(McpGrant, bool)` and is safe on routes that also allow guest methods. `MustGrant(r)` panics if no grant is attached.
- `UserFrom[User](r)` returns the checked `*User` (or `nil` on a guest method) without another query. `Authenticate` also attaches the user with `auth.WithUser`, so `auth.User[User](r)` works on authenticated requests.
- `grant.ClientFamily` is an analytics label from a known CIMD client ID or selected known callback (`"other"` for other OAuth clients, empty for personal access tokens). Use `grant.UserID` or `grant.ID` together with `grant.IsPersonalAccessToken()` for enforcement.

## Plain request guard (`Tokens`)

For non-MCP routes that do not need OAuth discovery challenges, scope middleware or guest methods, pass `laravelmcpoauth.Tokens[User]()` to `auth.Via`:

```go
route.Middleware(auth.Via(laravelmcpoauth.Tokens[User]())).
	Get("/api/account", accountHandler)
```

`Tokens` applies the same `Origin` check, bearer validation (OAuth and opt-in personal access tokens), `WithCanUse` policy and usage tracking. Missing or invalid credentials return `nil, nil`, producing Laravel's standard unauthenticated response without an OAuth challenge. Store or resolver outages return a `503` `*web.Error` with `Retry-After: 5` and `Cache-Control: no-store`.

## Personal access tokens

By default, both guards accept OAuth bearer tokens only. To accept application-managed personal access tokens alongside OAuth tokens, configure a disjoint prefix and resolver with [`WithPersonalAccessTokens`](cookbook.md#accept-application-managed-personal-access-tokens).

Both guards require a single `Authorization` header. When the extracted bearer starts with the personal access token prefix, the guard validates the raw header against a case-insensitive `Bearer` scheme, exactly one ASCII space and a bounded [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750#section-2.1) `b64token`. Malformed headers fail immediately without calling either verifier. Valid headers go only to the resolver; a `nil, nil` return is rejected as `invalid_token`, and any non-nil error becomes a generic `503` response.

## Suspending users

`WithCanUse` runs on every protected request so a suspended account stops working immediately:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithCanUse(func(ctx context.Context, user *User) (bool, error) {
		return !user.Suspended, nil
	}),
)
```

Token, grant and user lookups run against `db.Writer(r)` so revocations and account changes take effect immediately even when read replicas are configured.
