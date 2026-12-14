# 6. Public clients only and first-use code spending

Date: 2026-12-14

## Context

Some published client metadata documents declare `token_endpoint_auth_method: private_key_jwt`. Meanwhile,
allowing retries on an authorization code after a wrong PKCE verifier requires attempt counters and
breaks cross-implementation table sharing.

## Decision

Version 0.1 supports public clients only (`token_endpoint_auth_methods_supported: ["none"]`). Metadata
documents declaring another method are refused; such clients connect through DCR as public clients.
Authorization codes are claimed atomically on the first exchange attempt; any subsequent failure leaves
the code spent, and a second attempt revokes every token issued from that code.

## Consequences

Smaller attack surface and exact schema compatibility with `laravel-rust-mcp-oauth`.
