# Cookbook

Tested Go recipes for protecting MCP routes, enforcing scopes, accepting personal access tokens, branding approvals, managing connections and testing replay revocation.

Every recipe below is compiled and tested against SQLite in [`laravelmcpoauth/cookbook_test.go`](../laravelmcpoauth/cookbook_test.go).

## Protect an MCP route and assert the discovery challenge

Mount `laravelmcpoauth.Authenticate[User]` on your JSON-RPC route, allow a read-only discovery method for guests, and read `McpGrant` and `auth.User` on authenticated calls.

```go
route.Middleware(
	laravelmcpoauth.Authenticate[User](
		laravelmcpoauth.AllowGuestMethods("server/discover"),
		laravelmcpoauth.RequireScopes("mcp"),
	),
).Post("/mcp", func(r *web.Request) *web.Response {
	if grant, ok := laravelmcpoauth.GrantFrom(r); ok {
		user := auth.User[User](r)
		return web.JSON(map[string]any{
			"user_id":   user.AuthIdentifier(),
			"client_id": grant.ClientID,
			"scopes":    grant.Scopes,
		})
	}
	return web.JSON(map[string]any{"jsonrpc": "2.0", "result": "ok", "id": 1})
})
```

An unauthenticated `POST /mcp` calling `tools/list` returns `401` with `WWW-Authenticate: Bearer resource_metadata="...", scope="mcp offline_access"`, while a valid JSON-RPC 2.0 `POST` for `server/discover` reaches the handler with `GrantFrom(r)` returning `ok == false`.

## Enforce independent per-route scopes

Attach distinct `RequireScopes(...)` options to read and write endpoints so missing scopes fail with `403` before your handler runs.

```go
route.Middleware(
	laravelmcpoauth.Authenticate[User](laravelmcpoauth.RequireScopes("mcp")),
).Post("/mcp/read", readHandler)

route.Middleware(
	laravelmcpoauth.Authenticate[User](laravelmcpoauth.RequireScopes("mcp", "mcp:write")),
).Post("/mcp/write", writeHandler)
```

When a token holds `["mcp", "offline_access"]` without `"mcp:write"`, `POST /mcp/write` returns `403` with `WWW-Authenticate: Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="..."` and `Cache-Control: no-store`.

## Accept application-managed personal access tokens

Register `WithPersonalAccessTokens` with an ASCII prefix disjoint from `TokenPrefix` (`mcp_` by default) and a resolver that verifies the full credential for this MCP resource:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithPersonalAccessTokens("pat_", func(ctx context.Context, token mcpoauth.Secret) (*laravelmcpoauth.PersonalAccessToken[User], error) {
		return verifyMCPToken(ctx, token.Expose())
	}),
)
```

Return `nil, nil` for unknown, expired or revoked tokens, and a non-nil error when your credential store is unavailable (mapped to a generic `503` with `Retry-After: 5`). Supply a stable, non-secret record `ID` (not the raw token) and valid case-sensitive OAuth scope tokens in `Scopes`. Both `Authenticate` and `Tokens` run `WithCanUse` after the resolver, and `Authenticate` enforces `RequireScopes(...)` and exposes `grant.IsPersonalAccessToken() == true`.

## Brand the approval page and register a known client

Customize user display, scope descriptions, protected brand names and partner clients on `laravelmcpoauth.New`:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithUserDisplay(func(user *User) laravelmcpoauth.UserDisplay {
		return laravelmcpoauth.UserDisplay{Name: user.Name, Email: user.Email}
	}),
	laravelmcpoauth.WithScopeLabel("mcp", "Read your workspace items"),
	laravelmcpoauth.WithScopeLabel("mcp:write", "Create and edit workspace items"),
	laravelmcpoauth.WithProtectName("Acme Workspace"),
	laravelmcpoauth.WithKnownClient(
		mcpoauth.NewCIMDKnownClient("https://assistant.example/client.json", "Example Assistant").
			WithRedirect("https://assistant.example/callback"),
	),
	laravelmcpoauth.WithCanApprove(func(_ context.Context, user *User) (bool, error) {
		return user.Active, nil
	}),
	laravelmcpoauth.WithCanUse(func(_ context.Context, user *User) (bool, error) {
		return user.Active, nil
	}),
)
```

`WithProtectName` warns users when an unreviewed client imitates your product name, while `WithKnownClient` marks a partner's HTTPS callback as `Verified`.

## List and revoke connected assistants

Build a connected-apps screen with `Connections`, `Revoke` and `RevokeAll`. Each call scopes queries to the passed `auth.Authenticatable` user.

```go
connections, err := laravelmcpoauth.Connections(ctx, user)
if err != nil {
	return err
}

revoked, err := laravelmcpoauth.Revoke(ctx, connections[0].ID, user)
if err != nil {
	return err
}

count, err := laravelmcpoauth.RevokeAll(ctx, user)
if err != nil {
	return err
}
```

`Revoke` dispatches `GrantRevoked` with `ReasonUser`; `RevokeAll` dispatches `GrantRevoked` with `ReasonApplication`, both after the transaction commits.

## Test expiry and refresh replay with `Testing(ctx)`

Issue real database-backed tokens with `Testing(ctx).TokenFor(user)` and advance the test clock with `app.Travel`:

```go
tokens, err := laravelmcpoauth.Testing(app.Context()).TokenFor(user)
if err != nil {
	t.Fatal(err)
}

app.Post("/oauth/token", url.Values{
	"grant_type":    {"refresh_token"},
	"refresh_token": {tokens.Refresh},
	"client_id":     {tokens.ClientID},
}).AssertOK()

// Move past the 120-second retry grace window and replay the old refresh token.
app.Travel(3 * time.Minute)
app.Post("/oauth/token", url.Values{
	"grant_type":    {"refresh_token"},
	"refresh_token": {tokens.Refresh},
	"client_id":     {tokens.ClientID},
}).AssertStatus(http.StatusBadRequest)

if err := laravelmcpoauth.Testing(app.Context()).AssertRevoked(tokens.GrantID); err != nil {
	t.Fatal(err)
}
```

## Share existing tables during a cutover

Disable bundled migrations and scheduled pruning, match the existing prefixes, and opt into integer user IDs if your `grants.user_id` column is an integer:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithIntegerUserIDs(),
)
```

```dotenv
MCP_OAUTH_MIGRATIONS=false
MCP_OAUTH_SCHEDULE_PRUNE=false
MCP_OAUTH_TABLE_PREFIX=mcp_
MCP_OAUTH_TOKEN_PREFIX=mcp_
MCP_OAUTH_CLIENT_ID_PREFIX=mcp_c_
```

See [Existing tables](existing-tables.md) for collation and cutover requirements.

## Next steps

- Review all environment variables and options in [Configuration](configuration.md).
- Diagnose discovery, scope and replay failures in [Troubleshooting](troubleshooting.md).
