# Security

Summary of the threats `laravel-go-mcp-oauth` mitigates, what your application remains responsible for, and how to report a vulnerability.

See [design/threat-model.md](../design/threat-model.md) for the full threat model.

| Attack | What the package does |
| --- | --- |
| An app pretends to be Claude or ChatGPT | Verification requires a selected HTTPS callback tied to a known client. A known registration with a local callback gets a local-program prompt showing the claimed name. Unreviewed look-alikes get a cancel warning using NFKC and confusable-character folding. Every connection requires approval |
| A stolen authorization code | PKCE S256 is required. Bounded codes are spent on the first attempt (including oversized verifiers), live 5 minutes, and remain retained while tokens reference them so replay revokes all issued tokens |
| A stolen refresh token | Tokens rotate on every refresh. Reusing a live rotated token outside the 2-minute retry window, or after its successor was used, revokes the whole grant and dispatches `RefreshTokenReplayed` |
| A code sent to the wrong place | Callbacks match a registered URI exactly (loopback HTTP may vary only in port). Errors before the client and callback are trusted never redirect. Dangerous schemes, userinfo, fragments, dot segments, encoded slashes, non-numeric ports and reserved query parameters are refused |
| A token for another server | Each table set serves one MCP resource (`APP_URL` + `ResourcePath`). Give different resources different `TablePrefix` values. Redirects carry `iss` (RFC 9207) |
| A 401 challenge prompts clients to request privileged scopes | The challenge advertises only the route's required scopes or the first configured scope, plus `offline_access` |
| An approval inherits broader scopes | A grant is reused only for the same account, client and exact scope set. Code exchange checks scope agreement |
| Guest access across transports | Guest methods require one valid-UTF-8 JSON-RPC 2.0 object in an `application/json` POST with no duplicate top-level keys, no case-variant envelope keys and valid `params`/`id` types. `Authenticate` handles `OPTIONS` and returns CORS headers only to allowed origins |
| Two account IDs compare as one | String account keys and public client IDs compare byte for byte (`utf8mb4_0900_bin` on MySQL, `utf8mb4_nopad_bin` on MariaDB) |
| An older metadata fetch restores a removed callback | A permanent failure or callback removal writes an invalidation marker with no callbacks, even on a first fetch. Concurrent positive writes reconcile under row lock to the exact intersection of callbacks |
| A callback is removed during approval or before code exchange | Approval and code exchange recheck current registered callbacks inside their writer transactions |
| Cross-site requests and framing | The approval form uses Laravel's session CSRF token and sends `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Cache-Control: private, no-store` and `Referrer-Policy: same-origin`. Callback redirects send `Referrer-Policy: no-referrer` |
| SSRF through a metadata URL | `mcpoauth.HTTPDocuments` requires HTTPS on port 443, rejects local names before resolution, validates every resolved IP against private/loopback/link-local/CGNAT/reserved/NAT64/6to4/mapped ranges, pins the TCP connection to the checked IP, disables redirects/proxies/compression/keep-alive, caps headers at 32 KiB and body at 10 KiB with a 5-second timeout |
| A forged `Host` header | Every advertised URL is built from `APP_URL` and config, never from request headers |
| DNS rebinding against `/mcp` | `Authenticate` and `Tokens` reject browser `Origin` headers other than `APP_URL`'s origin and `AllowedOrigins(...)` |
| Endpoint flooding and CIMD amplification | Per-IP limits on authorize (checked before any fetch), register, token and revoke; per-account limits on approvals |
| A database leak | Only lowercase SHA-256 hex digests of 256-bit random codes and tokens are stored |
| Secrets in logs | `mcpoauth.Secret`, `mcpoauth.Digest`, `TestingTokens` and personal access `McpGrant` redact formatted values |
| A suspended user keeps access | `WithCanUse` runs on every protected request on `db.Writer`; `RevokeAll` ends every active grant |
| Revocation with an old or unrelated token | `POST /oauth/revoke` requires a non-blank `client_id` and verifies ownership, expiry and revocation state before revoking the grant |
| Mixed SQLite timestamps or malformed UTF-8 | Credential checks and pruning compare decoded UTC timestamps; SQLite text reads verify stored UTF-8 bytes |
| A database outage logging everyone out | Store and resolver errors return `503` with `Retry-After: 5`, never `401` |

## Application-managed personal access tokens

When you opt in via `WithPersonalAccessTokens`, registration requires a nonempty ASCII prefix disjoint from `TokenPrefix` (neither may start with the other). Credentials matching the personal access token prefix never query the OAuth store and must pass strict RFC 6750 `Bearer` header syntax before reaching the resolver.

The resolver receives a redacting `mcpoauth.Secret`. Any resolver error is discarded and mapped to a generic `503` response. Your application owns personal access token issuance, storage, resource binding, expiry and revocation; `Connections`, `Revoke`, `RevokeAll` and `POST /oauth/revoke` manage OAuth grants only.

## Reporting a vulnerability

Report vulnerabilities privately through [GitHub's private vulnerability reporting](https://github.com/bowerbird-si/laravel-go-mcp-oauth/security/advisories/new), not in a public issue. See [SECURITY.md](../SECURITY.md).
