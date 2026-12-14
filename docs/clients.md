# Clients

How `laravel-go-mcp-oauth` resolves assistants via Client ID Metadata Documents (CIMD) and dynamic registration (DCR), validates callbacks and identifies known clients.

## Client ID Metadata Documents (CIMD)

The MCP authorization specification's preferred registration method uses an HTTPS URL as `client_id` (such as `https://claude.ai/oauth/mcp-oauth-client-metadata`) serving a JSON metadata document. `laravelmcpoauth` fetches the document through `mcpoauth.HTTPDocuments`, verifies `client_id` matches the URL exactly, and caches the registration for `MCP_OAUTH_METADATA_CACHE_HOURS` (24 hours).

Because anyone can pass an arbitrary URL to `/oauth/authorize`, fetching enforces strict SSRF controls:

- HTTPS on port 443 only, with no userinfo, query or fragment;
- local names (`localhost`, `*.local`, `*.internal`, `*.home.arpa`) are refused before any DNS lookup;
- resolved addresses must be public (private, loopback, link-local, CGNAT, documentation, benchmarking, multicast, broadcast, NAT64, 6to4 and IPv4-mapped non-public ranges are refused), and TCP connects directly to the checked IP;
- no redirects, no environment proxy, no cookies, no response compression, no keep-alive reuse, a 5-second timeout, a 32 KiB header cap and a 10 KiB body cap.

On a transient failure (timeout, connection error or 5xx), the registry falls back to a cached copy with callbacks if it is younger than `MCP_OAUTH_METADATA_MAX_STALE_HOURS` (168 hours) when the fallback decision runs. A 4xx response, invalid document or removal of a previously registered callback writes an invalidation marker (empty `redirect_uris` array and a new `metadata_fetched_at`) even on a first fetch; resolution refuses the marker until `MCP_OAUTH_METADATA_CACHE_HOURS` elapses.

When two positive refreshes overlap, the store locks the client row and keeps only callbacks present in both versions (exact string equality, preserving stored order), advancing `metadata_fetched_at` by at least one tick. An empty intersection becomes an invalidation marker, and an existing marker stays in place. A 15-second cache lock reduces duplicate fetches when the configured cache store supports exclusion.

Disable CIMD with `MCP_OAUTH_CIMD=false`.

## Dynamic registration (DCR)

Clients without a metadata document register with `POST /oauth/register` (RFC 7591) and receive a `client_id` prefixed with `MCP_OAUTH_CLIENT_ID_PREFIX` (`mcp_c_` by default). Disable DCR with `MCP_OAUTH_DCR=false`; the `registration_endpoint` field is then omitted from RFC 8414 metadata.

Registrations are limited to `MCP_OAUTH_REGISTRATIONS_PER_HOUR` per IP address (30 by default).

## Public clients only

Every client is public (`token_endpoint_auth_method: "none"`) and authenticates exchanges with PKCE S256. Dynamic registration ignores any requested authentication method and responds with `"none"`. CIMD documents declaring another method (such as `private_key_jwt`) are rejected; those assistants connect through dynamic registration instead.

## Redirect URIs

A registered callback (`redirect_uri`) must be one of:

- an HTTPS URL with a valid web host;
- loopback HTTP (`http://127.0.0.1`, `http://[::1]` or `http://localhost`, any port);
- a private-use application scheme (such as `cursor://anysphere.cursor-mcp/oauth/callback`).

Refused: `javascript:`, `data:`, `file:`, `vbscript:`, `about:`, `blob:`, `ftp:`, `ws:`, `wss:`, `intent:`, `view-source:`, non-loopback `http:`, userinfo, fragments, backslashes, dot segments (literal or `%2e`), encoded slashes (`%2f`/`%5c`), control characters, non-numeric ports, URIs over 1024 bytes, and queries containing `code`, `state`, `iss` or `error`. Matching is exact except loopback HTTP callbacks may vary in port.

## Known clients

`mcpoauth.BuiltInKnownClients()` recognizes Claude, Claude Code, ChatGPT, Codex, Cursor, VS Code, Gemini CLI and MCP Inspector. Add application-specific clients with `WithKnownClient`:

```go
laravelmcpoauth.New[User](
	laravelmcpoauth.WithKnownClient(
		mcpoauth.NewCIMDKnownClient("https://assistant.example/oauth/client.json", "Example Assistant").
			WithRedirect("https://assistant.example/oauth/callback"),
	),
	laravelmcpoauth.WithKnownClient(
		mcpoauth.NewRedirectKnownClient("Other Assistant", "other").
			WithRedirect("https://other.example/oauth/callback"),
	),
)
```

Verification requires a selected HTTPS callback tied to a known client. A known registration using a loopback or private-use callback renders as a local program and displays the claimed name.

Run `mcp-oauth:clients` to list registered clients, their families, grant counts and last-used timestamps.
