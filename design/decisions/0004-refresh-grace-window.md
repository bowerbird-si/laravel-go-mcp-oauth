# 4. A grace window for refresh retries

Date: 2026-12-14

## Context

RFC 9700 recommends revoking a grant when a refresh token is reused. Real clients lose responses due to
timeouts or crashes between sending and persisting, then retry with the old token.

## Decision

A rotated refresh token presented again within `RefreshGraceSeconds` (default 120), whose successor is
still unused (`updated_at == created_at` and neither rotated nor revoked), revokes that successor and
issues a fresh pair. Any other reuse of an unexpired refresh token revokes the whole grant and emits
`RefreshTokenReplayed`.

## Consequences

A retrying client stays connected. An attacker who replays a stolen token inside the grace window before
the legitimate client uses its successor gets a pair, but the legitimate client's next refresh revokes
the grant.
