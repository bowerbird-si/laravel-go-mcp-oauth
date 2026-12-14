# Getting started

Install `laravel-go-mcp-oauth`, register `laravelmcpoauth.New` on a Laravel for Go application and connect an AI assistant to your MCP route.

## Requirements

- Go 1.27 or newer and `go.laravel.com` v0.3.0 with a database (PostgreSQL, MySQL/MariaDB or SQLite).
- Session sign-in (`auth.Session[models.User]{}`) for your users: the approval page uses it.
- `APP_URL` set to your public HTTPS address. Outside the `local` and `testing` environments, `laravelmcpoauth` refuses to start without HTTPS because every advertised URL is built from `APP_URL`.

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-mcp-oauth
```

The module ships two packages:

- `github.com/bowerbird-si/laravel-go-mcp-oauth` (`mcpoauth`): framework-free OAuth 2.1 protocol rules and SSRF-safe CIMD fetcher. Uses only the Go standard library and `golang.org/x/text` (BSD-3-Clause).
- `github.com/bowerbird-si/laravel-go-mcp-oauth/laravelmcpoauth`: Laravel for Go adapter built on `go.laravel.com` v0.3.0.

Register the package with your user model and mount your session middleware on the web group:

```go
package main

import (
	"context"

	"github.com/bowerbird-si/laravel-go-mcp-oauth/laravelmcpoauth"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func appOptions() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			laravelmcpoauth.New[User](
				laravelmcpoauth.WithCanUse(func(_ context.Context, user *User) (bool, error) {
					return user.Active, nil
				}),
			),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[User]{})
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Middleware(
					laravelmcpoauth.Authenticate[User](
						laravelmcpoauth.AllowGuestMethods("server/discover"),
						laravelmcpoauth.RequireScopes("mcp"),
					),
				).Any("/mcp", mcpHandler)
			},
		},
	}
}
```

Run your application's migrations to create the five OAuth tables (`mcp_oauth_clients`, `mcp_grants`, `mcp_authorization_requests`, `mcp_authorization_codes`, `mcp_tokens`).

The package registers:

- RFC 9728 and RFC 8414 discovery routes under `/.well-known/`;
- OAuth endpoints under `/oauth` (`register`, `authorize`, `token`, `revoke`);
- embedded approval and problem views (`mcp-oauth::approve` and `mcp-oauth::problem`);
- the `mcp-oauth:prune` and `mcp-oauth:clients` console commands and a daily prune schedule.

## Protect the MCP route

Attach `laravelmcpoauth.Authenticate[User]` to any handler serving your MCP endpoint. A request without a bearer token receives the discovery challenge assistants look for:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://app.example/.well-known/oauth-protected-resource/mcp", scope="mcp offline_access"
Cache-Control: no-store
```

Inside your authenticated handler, read the checked grant with `laravelmcpoauth.MustGrant(r)` (or `laravelmcpoauth.GrantFrom(r)`) and the checked user with `laravelmcpoauth.UserFrom[User](r)` or `auth.User[User](r)`.

## Connect an assistant

Add `https://app.example/mcp` as a remote MCP server or custom connector in your assistant. It opens your approval page in the browser. Log in if you are not already signed in, click **Connect**, and the assistant receives tokens.

To check from the command line, use the MCP Inspector:

```shellscript
npx @modelcontextprotocol/inspector
```

To test protected routes without running the browser flow, issue real database-backed tokens with `laravelmcpoauth.Testing(ctx).TokenFor(user)`; see [Testing](testing.md).

## Next

- [Protecting routes](protecting-routes.md): scopes, guest methods, `Tokens`, and personal access tokens.
- [The approval page](approval-page.md): custom display names, scope labels and template overrides.
- [Configuration](configuration.md): every `MCP_OAUTH_*` setting and package option.
- [Cookbook](cookbook.md): complete, tested Go recipes.
- [Troubleshooting](troubleshooting.md): startup checks, `401`/`403`/`503` responses and metadata rejections.
