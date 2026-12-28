# laravel-go-mcp-oauth

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-mcp-oauth/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-mcp-oauth/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-mcp-oauth) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-mcp-oauth/) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

OAuth 2.1 sign-in for MCP servers in Go and [Laravel for Go](https://github.com/laravel/go-framework), so people can connect your app to Claude, ChatGPT, Cursor, VS Code and other AI assistants with their normal account and one click instead of pasting an API key.

It provides RFC 9728 and RFC 8414 discovery documents, client registration via Client ID Metadata Documents (CIMD) over SSRF-safe pinned public HTTPS and dynamic registration (DCR), an overridable `html/template` approval page backed by your own session sign-in, rotating opaque hashed tokens with replay detection, route middleware (`laravelmcpoauth.Authenticate`), and a plain `auth.Via` request guard (`laravelmcpoauth.Tokens`). Both guards can also accept [application-managed personal access tokens](docs/cookbook.md#accept-application-managed-personal-access-tokens) when you opt in.

The root `mcpoauth` package has no framework imports and builds on 32-bit `GOARCH=386`. The `laravelmcpoauth` subpackage integrates with `go.laravel.com` v0.4.0.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-mcp-oauth
```

```go
package main

import (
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
				laravelmcpoauth.WithConfig(func(cfg *laravelmcpoauth.Config) {
					cfg.Scopes = []string{"mcp", "mcp:write"}
				}),
			),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Middleware(laravelmcpoauth.Authenticate[User](
					laravelmcpoauth.RequireScopes("mcp"),
				)).Any("/mcp", func(r *web.Request) *web.Response {
					grant := laravelmcpoauth.MustGrant(r)
					return web.JSON(map[string]bool{"write": grant.Can("mcp:write")})
				})
				route.Middleware(auth.Via(laravelmcpoauth.Tokens[User]())).
					Get("/account", func(r *web.Request) *web.Response {
						return web.Text(auth.User[User](r).AuthIdentifier())
					})
			},
		},
	}
}
```

The same setup is compiled in [`laravelmcpoauth/example_test.go`](laravelmcpoauth/example_test.go) (it needs your database and session middleware to serve requests). Standalone framework-free core examples run in CI in [`example_test.go`](example_test.go).

## What happens when an assistant connects

1. It calls `/mcp` without a token and receives `401` with `WWW-Authenticate: Bearer resource_metadata="…", scope="mcp offline_access"`.
2. It reads the two discovery documents and registers by Client ID Metadata Document or dynamic registration.
3. It opens your approval page in the browser. The user logs in with your normal sign-in and clicks **Connect**.
4. It exchanges the single-use authorization code (PKCE S256) for an access token (and a refresh token when `offline_access` is granted, which is the default when `scope` is omitted).
5. When the access token expires, it rotates the refresh token for a new pair. A 2-minute retry grace window recovers lost responses when the successor is unused; any other reuse of a live refresh token revokes the entire grant.

## Installation and configuration

See the [guide](docs/index.md): [getting started](docs/getting-started.md), [protecting routes](docs/protecting-routes.md), [the approval page](docs/approval-page.md), [clients](docs/clients.md), [tokens and connections](docs/tokens-and-connections.md), [configuration](docs/configuration.md), [existing tables](docs/existing-tables.md), [testing](docs/testing.md), [cookbook](docs/cookbook.md), [troubleshooting](docs/troubleshooting.md) and [security](docs/security.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-mcp-oauth` | `go.laravel.com` v0.4.0 | v0.4.0 | v0.4.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
76 tests · 10 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-mcp-oauth`](https://github.com/bowerbird-si/laravel-rust-mcp-oauth) ([docs](https://oss.bowerbird.si/mcp-oauth/)): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

- [`laravel/mcp`](https://github.com/laravel/mcp) and [Laravel Passport](https://github.com/laravel/passport) (both MIT): follows the public flow of `Mcp::oauthRoutes()` without Passport, adding CIMD support and opaque hashed tokens.
- The [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and the RFCs it builds on.
- Built for [Laravel for Go](https://github.com/laravel/go-framework).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
