# 2. Framework-free root core package and Laravel adapter subpackage

Date: 2026-12-14

## Context

Go packages in `bowerbird-si` keep protocol and security logic free of framework imports so plain Go
applications can use them directly and so `kit ci`'s 32-bit `GOARCH=386` build step checks the core
(while `go.laravel.com@v0.3.0/pagination` currently overflows 32-bit `int`).

## Decision

Ship one Go module (`github.com/bowerbird-si/laravel-go-mcp-oauth`) with two packages:

- root package `mcpoauth`: all OAuth 2.1 protocol rules, client identification, secret/digest primitives
  and the SSRF-safe CIMD HTTP fetcher, importing only the Go standard library and
  `golang.org/x/text/unicode/norm`;
- subpackage `laravelmcpoauth`: the `laravel.Package` integration, writer-backed SQL store, migrations,
  HTTP endpoints, embedded `html/template` views, `Authenticate` middleware, `Tokens` request guard,
  events, CLI commands and test helpers.

## Consequences

One module and one release version. The root package compiles cleanly on 32-bit `GOARCH=386` and can be
unit- and fuzz-tested without starting a Laravel application.
