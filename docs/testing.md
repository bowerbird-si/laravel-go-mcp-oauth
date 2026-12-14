# Testing

Use `laravelmcpoauth.Testing(ctx)` to issue real database-backed OAuth tokens, stub CIMD documents in memory and assert grant revocation in Go tests.

```go
func TestExpiredTokenIsRefused(t *testing.T) {
	app := newTestApp(t)
	user := createUser(t, app)

	tokens, err := laravelmcpoauth.Testing(app.Context()).TokenFor(user)
	if err != nil {
		t.Fatal(err)
	}

	app.WithToken(tokens.Access).
		PostJSON("/mcp", map[string]any{"jsonrpc": "2.0", "method": "tools/list", "id": 1}).
		AssertOK()

	app.Travel(61 * time.Minute)

	res := app.WithToken(tokens.Access).
		PostJSON("/mcp", map[string]any{"jsonrpc": "2.0", "method": "tools/list", "id": 1})
	res.AssertStatus(http.StatusUnauthorized)
	if !strings.Contains(res.Header.Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("unexpected challenge: %s", res.Header.Get("WWW-Authenticate"))
	}
}
```

`Testing(ctx).TokenFor(user)` returns a `TestingTokens` value (`Access`, `Refresh`, `GrantID`, `ClientID`) backed by real client, grant and token rows using your configured prefixes. `TestingTokens.String()` redacts both tokens.

| Helper | What it does |
| --- | --- |
| `TokenFor(user)` | Creates a client, grant and access/refresh token pair for `user` |
| `Client(registration, metadata)` | Persists a `CIMD` or `DCR` client fixture |
| `Pending(client, auth, state)` | Persists a pending approval request and returns its random ID |
| `FakeMetadata(url, document)` | Registers a JSON metadata document in the test app's `*mcpoauth.FakeDocuments` |
| `AssertRevoked(grantID)` | Returns an error unless the grant exists and has `revoked_at` set |

## Stubbing CIMD documents

In `APP_ENV=testing`, `laravelmcpoauth` installs a `*mcpoauth.FakeDocuments` fetcher automatically unless you pass `WithDocuments(...)`. You can populate it per test with `FakeMetadata`:

```go
err := laravelmcpoauth.Testing(app.Context()).FakeMetadata(
	"https://assistant.example/client.json",
	map[string]any{
		"client_id":     "https://assistant.example/client.json",
		"client_name":   "Example Assistant",
		"redirect_uris": []string{"https://assistant.example/callback"},
	},
)
```

Or pass a shared `*mcpoauth.FakeDocuments` explicitly with `laravelmcpoauth.WithDocuments(docs)`. Registering `*mcpoauth.FakeDocuments` outside `APP_ENV=testing` fails application startup.

## Testing refresh replay

```go
tokens, err := laravelmcpoauth.Testing(app.Context()).TokenFor(user)
if err != nil {
	t.Fatal(err)
}

refresh := func(tok string) *webtest.Response {
	return app.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok},
		"client_id":     {tokens.ClientID},
	})
}

refresh(tokens.Refresh).AssertOK()
app.Travel(3 * time.Minute)
refresh(tokens.Refresh).AssertStatus(http.StatusBadRequest)

if err := laravelmcpoauth.Testing(app.Context()).AssertRevoked(tokens.GrantID); err != nil {
	t.Fatal(err)
}
```
