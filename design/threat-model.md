# Threat model

What the module protects, who attacks it, and which rule stops each attack. Each rule has a test; the
test names are listed in `docs/security.md`.

## Assets

- **Grants**: a person's permission for one app to act as them on the MCP server.
- **Access and refresh tokens**, and **authorization codes**: bearer credentials for a grant.
- **Personal access tokens**: application-managed bearer credentials accepted when explicitly enabled.
- **The approval decision**: a person's click that creates a grant.
- **The server's network position**: the CIMD fetcher makes outbound requests on anyone's behalf.

## Attackers

1. A malicious MCP client, or a page pretending to be one, that a person is tricked into approving.
2. Someone who holds a leaked code or refresh token (logs, a shared screen, a compromised client).
3. A malicious website in the person's browser (CSRF, clickjacking, DNS rebinding).
4. An unauthenticated attacker on the internet hitting the endpoints at volume.
5. A client ID URL chosen to reach the server's own network (SSRF).

## Threats and rules

| Threat | Rule |
| --- | --- |
| Consent phishing: an app named "Claude" that isn't | The selected HTTPS callback must be tied to a known client for verification. A known registration with a local callback gets a local-program prompt that shows the claimed name. Unreviewed names get a cancel warning when a run of adjacent folded whole words matches a protected name after separators are removed. Each connection requires approval |
| Code interception | PKCE S256 required; `plain` and missing challenges refused; verifier length and alphabet checked; codes bound to client, redirect URI, challenge, resource and scopes |
| Code replay | Codes are single use; expired codes stay retained while any token row still references them, so a second use revokes every token issued from the code (including rotated descendants) |
| Brute force of a verifier | A bounded code is spent by its first exchange attempt, right or wrong (including an oversized verifier, rejected inside the claim without hashing); codes live five minutes |
| Refresh token theft | Rotation on every use; reuse outside the grace window, or of a token whose successor was used, revokes the whole grant and emits `RefreshTokenReplayed` |
| Open redirect | Redirect URIs matched exactly (loopback: any port); errors before the client and redirect URI are trusted never redirect; userinfo, fragments, non-numeric ports, dot segments and dangerous schemes refused |
| Token for another server used here | RFC 8707 resource checked at authorize and token exchange. Each table set serves exactly one resource. Deployments with different resources need different `TablePrefix` values |
| An approval inherits a different scope set | Grant reuse requires the same account, client and exact scope set. Each code exchange verifies that its scope set matches the grant |
| Two account IDs compare as one | String account keys compare byte for byte, including trailing spaces (`utf8mb4_0900_bin` on MySQL, `utf8mb4_nopad_bin` on MariaDB) |
| Guest access across transports | A guest method requires a single valid-UTF-8 JSON-RPC 2.0 object in an `application/json` POST with no duplicate top-level keys, no case-variant envelope keys and valid `params`/`id` types. The guard handles OPTIONS and attaches CORS headers only to allowed origins |
| Mix-up between authorization servers | `iss` on every authorization response (RFC 9207) |
| CSRF on the approval form | The `web` group's CSRF check; the pending approval is bound to its random 128-bit ID and consumed once |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY` on the approval page |
| Code leaked through Referer | `Referrer-Policy: no-referrer` on the redirect that carries the code |
| SSRF through CIMD | HTTPS on 443 only; public addresses only, checked after resolution; connection pinned to the checked address; no redirects, proxies, compression or cookies; 5 s and 10 KB caps; local names refused |
| Metadata or resource poisoned by a forged `Host` | Every advertised URL comes from `APP_URL` and config |
| DNS rebinding against the MCP route | The `Origin` check compares against `APP_URL`, never `Host` |
| Endpoint flooding, CIMD fetch amplification | Per-address limits on authorize (checked before any fetch), register, token and revoke; per-account limits on approvals |
| Database leak | Only SHA-256 digests of codes and tokens are stored; tokens are 256-bit random, so digests cannot be reversed |
| Secrets in logs | `Secret`, `Digest`, `TestingTokens` and personal access grants redact sensitive values in `String` and `GoString` output |
| Suspended or deleted user keeps access | `can_use` on every protected request; `RevokeAll` for suspension, password changes and deletion; token, grant and user read from the writer (`db.Writer`) |
| A disconnected client keeps a sibling token | Revoking a live token issued to the supplied client revokes the whole grant |
| Revocation with an absent, blank or mismatched client ID or a stale token | The endpoint requires a nonblank client ID and verifies ownership, expiry and revocation state before ending a grant. Unknown, expired, revoked and other clients' tokens leave grants unchanged |
| Mixed timestamp formats in a shared SQLite database skip revocation or cause early pruning | Credential decisions and prune cutoffs compare decoded UTC instants. SQLite acquires its writer lock before claims and pruning, and invalid UTF-8 text is rejected |
| A known client's callback hidden among others in a DCR registration | "Verified" is decided from the selected redirect URI, not from the registration as a whole |
| A stale CIMD document keeps a removed callback alive | A permanent failure or a callback removal writes a marker with no callbacks, even when no row exists. On a successful fetch that conflicts with a concurrent write, reconciliation locks the client row and keeps only callbacks shared by both versions, using exact string equality. An empty intersection becomes a marker and an existing marker stays in place. Transient failures and lock contention use only copies within the stale limit at the fallback decision |
| Unauthenticated CIMD requests leave unused registrations and markers in storage | Daily pruning removes CIMD rows once their metadata is older than the cache and maximum stale periods combined. Locks protect the final check for grants and unexpired pending approvals |
| A callback is removed after authorization started | Approval and code exchange check the current callbacks in their writer transactions |
| An app chooses a name to influence rate limits | Client family is for analytics. Known CIMD IDs and known selected callbacks supply the label, and other apps are labelled `other`. Enforcement uses the grant ID or account |
| A refresh requests fewer scopes than its tokens would carry | A nonempty refresh scope must equal the approved set. Wider and narrower sets are rejected before rotation. Empty and omitted scopes use the approved set |
| Storage outage forcing mass re-authentication | A store error gives 503, not 401 |
| A challenge prompts assistants to request privileged scopes | A 401 offers the scopes explicitly required by the route or just the first configured scope, plus `offline_access` |
| A personal access token is checked as an OAuth grant | Registration requires disjoint prefixes. A matching bearer reaches only the application resolver after verifying a single raw `Authorization` field with case-insensitive `Bearer`, one ASCII space and a bounded RFC 6750 `b64token`. A malformed field, resolver miss or error terminates authentication |
| A personal access token bypasses account or route policy | Both guards check `can_use`. `Authenticate` checks required route scopes against validated scope tokens before running the route |
| A personal access token leaks through a resolver error | `Secret` redacts formatted output. Both guards discard resolver errors and return a generic 503. The application supplies a non-secret record ID (verified not equal to the raw token) and controls all logging inside the resolver |
| Header injection in the challenge | Quoted strings are escaped and control characters rejected in `WWW-Authenticate` |

Both credential sources share the same response contract within each guard:

- `laravelmcpoauth.Authenticate` returns OAuth JSON errors with `Cache-Control: no-store`. The 401
  `invalid_token` and 403 `insufficient_scope` responses include an RFC 9728 `WWW-Authenticate`
  challenge. The 503 `temporarily_unavailable` response includes `Retry-After: 5` and omits the challenge.
- `laravelmcpoauth.Tokens` follows `auth.Via`'s guard contract. Missing or invalid credentials return
  `nil, nil` (Laravel's standard unauthenticated response without an OAuth JSON body or challenge). An
  unavailable store or resolver returns a 503 error with `Retry-After: 5` and `Cache-Control: no-store`.

## Out of scope

- A compromised application server or database with write access.
- Malware on the person's machine that reads the client's token store.
- The security of the application's own sign-in; the approval page relies on it.
- Application-managed personal access token issuance, storage, expiry, revocation and resource binding.
  The package relies on the application resolver for these checks.
