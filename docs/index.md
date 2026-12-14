# laravel-go-mcp-oauth

OAuth 2.1 sign-in for MCP servers in Go and Laravel for Go, so users can connect AI assistants with their normal account instead of copying API keys.

When someone adds your MCP server to Claude, ChatGPT, Cursor, VS Code or another assistant, the assistant discovers your endpoints automatically, signs the user in through your app and receives rotating, hashed bearer tokens. The root `mcpoauth` package ships the framework-free protocol rules and SSRF-safe CIMD fetcher, while `laravelmcpoauth` provides the Laravel for Go integration.

## Start

- [Getting started](getting-started.md) — install the module, register `laravelmcpoauth.New`, run migrations and protect your MCP route.
- [Protecting routes](protecting-routes.md) — guard `/mcp` with `Authenticate`, read `McpGrant` and `auth.User`, allow guest methods, enforce route scopes and accept personal access tokens.

## Integration

- [The approval page](approval-page.md) — customize user display, scope labels, known clients and the embedded `html/template` views.
- [Clients](clients.md) — how Client ID Metadata Documents (CIMD), dynamic registration (DCR) and lookalike checks work.
- [Tokens and connections](tokens-and-connections.md) — list and revoke connections with `Connections`, `Revoke` and `RevokeAll`, listen for events and prune expired records.
- [Testing](testing.md) — issue database-backed test tokens with `Testing(ctx)`, stub metadata documents and verify replay revocation.

## Operations and reference

- [Configuration](configuration.md) — every `MCP_OAUTH_*` environment variable, package option, lifetime, rate limit and `APP_URL` rule.
- [Existing tables](existing-tables.md) — share an existing schema (including with `laravel-rust-mcp-oauth`), disable bundled migrations and align integer user IDs or prefixes.
- [Security](security.md) — threat model, SSRF pinning, PKCE S256, token hashing, personal access tokens and replay detection guarantees.

## Recipes and help

- [Cookbook](cookbook.md) — complete, tested Go recipes for protected routes, scopes, personal access tokens, approval branding, connections management and clock-driven replay tests.
- [Troubleshooting](troubleshooting.md) — diagnose `APP_URL` startup failures, `401`/`403`/`503` responses, guest context panics and refresh replay.

Community package, not affiliated with Laravel.
