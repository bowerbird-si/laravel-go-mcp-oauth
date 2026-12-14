# 5. Middleware for MCP routes and request guard for plain routes

Date: 2026-12-14

## Context

`auth.Via` cannot shape RFC 9728 `WWW-Authenticate` challenges on 401/403 or allow guest JSON-RPC
methods such as `server/discover`. MCP servers also turn tool errors into JSON-RPC tool results, losing
HTTP 403 challenges.

## Decision

`laravelmcpoauth.Authenticate[U]` is the primary middleware for MCP routes. It checks `Origin`, handles
`OPTIONS`, allows listed guest JSON-RPC POST methods, checks OAuth or opt-in personal access tokens,
enforces route scopes, attaches both `McpGrant` and `auth.WithUser(ctx, user)` to the request context,
and emits RFC 9728 challenges. `laravelmcpoauth.Tokens[U]()` is also exported for `auth.Via` on routes
that do not need guest methods or OAuth challenges.

## Consequences

Works on any route and any MCP server implementation, and handlers can read the authenticated user with
either `laravelmcpoauth.UserFrom[U](r)` or `auth.User[U](r)`.
