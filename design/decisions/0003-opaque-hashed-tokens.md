# 3. Opaque, hashed tokens with configurable prefixes and tables

Date: 2026-12-14

## Context

Access tokens can be JWTs, encrypted blobs or opaque random strings. JWTs and encrypted tokens cannot
be withdrawn before expiry without a lookup anyway, and encrypted tokens die when the app key rotates.

## Decision

Codes and tokens are 256-bit random strings with a type prefix (`<prefix>at_`, `rt_`, `ac_`). Only their
lowercase SHA-256 hex digests are stored. Token prefix, client ID prefix and table prefix are configurable,
and the database schema matches `laravel-rust-mcp-oauth`.

## Consequences

Every protected request reads the token row on the writer, giving immediate revocation. A leaked database
contains no usable tokens. Secret scanners can recognise the prefixes. Go and Rust applications serving
the same resource can share the tables in both directions.
