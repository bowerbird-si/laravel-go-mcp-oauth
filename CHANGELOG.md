# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

### Added

- An optional SQLite integration test with the Rust adapter and shared database tests for client IDs that differ by case or trailing spaces.

### Deprecated

- `Version` retains its current value. Read the module version from `runtime/debug.ReadBuildInfo` instead.

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-mcp-oauth v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-mcp-oauth@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-mcp-oauth v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).
- Implemented `auth.Users.FindByEmail` on test user stores for Laravel for Go v0.4.0.

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-mcp-oauth v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-mcp-oauth@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-mcp-oauth v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

### Added

- Framework-free `mcpoauth` core package covering PKCE S256, exact redirect URI matching, resource and scope validation, discovery documents (RFC 8414 and RFC 9728), bearer challenges, guest JSON-RPC method inspection, client metadata parsing (CIMD and DCR), and SSRF-safe IP-pinned HTTPS CIMD fetching.
- `laravelmcpoauth` adapter for Laravel for Go (`go.laravel.com` v0.3.0): discovery, CIMD and DCR endpoints, overridable `html/template` approval and problem views, authorization-code exchange with atomic first-use spending and replay revocation, rotating opaque SHA-256-hashed refresh tokens with a 120-second grace window, RFC 7009 revocation, `Authenticate` route middleware with opt-in guest JSON-RPC methods and CORS support, `Tokens` request guard, opt-in application-managed personal access tokens (`WithPersonalAccessTokens`), connections management API, five migrations (SQLite, PostgreSQL, MySQL and MariaDB), events, CLI commands (`mcp-oauth:prune`, `mcp-oauth:clients`), daily pruning schedule, and test helpers (`Testing`).
- Conformance suite, database matrix tests, cookbook integration tests, 10 fuzz targets, design specification, threat model, architecture decision records, and user guides.
