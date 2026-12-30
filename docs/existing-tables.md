# Existing tables

Share an existing OAuth schema (such as one created by `laravel-rust-mcp-oauth` or another service for the same MCP resource) so assistants stay connected across migrations.

## The five tables

With the default `TablePrefix` (`mcp_`):

| Table | Holds |
| --- | --- |
| `mcp_oauth_clients` | Client registrations (`cimd` or `dcr`), metadata, callbacks, family, `metadata_fetched_at` and `last_used_at` |
| `mcp_grants` | User approvals per client and exact scope set, with `last_used_at` and `revoked_at` |
| `mcp_authorization_requests` | Pending browser approvals keyed by random 128-bit IDs |
| `mcp_authorization_codes` | Authorization codes stored as SHA-256 hex digests with PKCE challenge, redirect URI, resource and scopes |
| `mcp_tokens` | Access and refresh tokens stored as SHA-256 hex digests with expiry, rotation (`rotated_at`, `replaced_by_id`) and `revoked_at` |

The schema in [`laravelmcpoauth/migrations.go`](../laravelmcpoauth/migrations.go) matches [`laravel-rust-mcp-oauth`](https://oss.bowerbird.si/mcp-oauth/) column for column and stays stable within a minor version.

## Sharing tables

One table set serves one MCP resource. Use different `TablePrefix` values for applications serving different resources.

Point `laravelmcpoauth` at the existing tables while sharing them:

```dotenv
MCP_OAUTH_MIGRATIONS=false
MCP_OAUTH_SCHEDULE_PRUNE=false
MCP_OAUTH_TABLE_PREFIX=mcp_
MCP_OAUTH_TOKEN_PREFIX=mcp_
MCP_OAUTH_CLIENT_ID_PREFIX=mcp_c_
MCP_OAUTH_SCOPES=mcp
```

> **Note on pruning during coexistence:** `laravel-go-mcp-oauth` retains expired authorization-code rows while any issued token still references them so code replay can revoke active tokens after pruning. If the other service deletes expired authorization codes unconditionally (as `laravel-rust-mcp-oauth` 0.3.0 does), running its pruner against shared tables clears `mcp_authorization_code_id` on live tokens and disables code-replay revocation. Switch scheduled pruning to `laravel-go-mcp-oauth` (or another pruner that preserves referenced codes) before routing OAuth traffic to Go.

If the existing `grants.user_id` column is a signed integer instead of text, pass `WithIntegerUserIDs()`:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithIntegerUserIDs(),
)
```

`WithIntegerUserIDs()` requires `Migrations: false` and fails registration if bundled migrations remain enabled.

Both implementations follow the same storage layout and rules (lowercase SHA-256 hex digests of full tokens, refresh rotation with `replaced_by_id`/`rotated_at`, whole-grant revocation, and identical table and column definitions):

- tokens stored in the shared schema validate, refresh and revoke in `laravel-go-mcp-oauth`;
- tokens issued by `laravel-go-mcp-oauth` write matching hashes, rotation links and revocation timestamps.

CI runs the storage suite against SQLite, PostgreSQL and MySQL 8, plus an external-writer SQLite shared-schema fixture. MariaDB uses `utf8mb4_nopad_bin` when selected via `mariadb://` (`TEST_MARIADB_URL` runs the suite against MariaDB). Before cutting over production traffic between two implementations, run an integration smoke check against your target database engine and version.

String `user_id` and `client_id` columns must compare byte for byte, including trailing spaces. The bundled migrations configure `utf8mb4_0900_bin` on MySQL and `utf8mb4_nopad_bin` on MariaDB (selected with a `mariadb://` URL). Application-owned tables must use equivalent collations.

## Check both adapters on SQLite

From the repository root, build the Rust test peer and run the Go integration test.
The test uses a temporary database. Each adapter issues a grant, the other rotates
its tokens, and the issuer revokes the grant. The test checks that both adapters
see the changes.

```sh
cargo build --manifest-path laravelmcpoauth/testdata/interop/Cargo.toml
MCP_OAUTH_RUST_PEER="$PWD/laravelmcpoauth/testdata/interop/target/debug/oauth-interop" \
  go test -count=1 -run '^TestRustInterop$' ./laravelmcpoauth
```

If Cargo puts builds in a shared directory, use the path to its `debug/oauth-interop` binary.

## Cutover order

1. Deploy the Go service against the shared tables with `MCP_OAUTH_MIGRATIONS=false` and `MCP_OAUTH_SCHEDULE_PRUNE=false` alongside the existing service.
2. Before routing OAuth traffic to Go, disable the previous service's pruner and enable `MCP_OAUTH_SCHEDULE_PRUNE=true` on the Go service (or use a pruner that retains authorization codes still referenced by tokens) so code-replay revocation stays intact across rotations.
3. Route discovery documents, OAuth endpoints and `/mcp` to the Go service.
4. After retiring the previous service, hand migration ownership to the Go application.
