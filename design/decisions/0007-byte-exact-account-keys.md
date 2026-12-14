# 7. Byte-exact account keys and client IDs

Date: 2026-12-14

## Context

The grant table stores string account IDs as text. On MySQL and MariaDB, `utf8mb4_bin` treats trailing
spaces as padding, so `"user"` and `"user "` would compare equal.

## Decision

Set table charset `utf8mb4` with collation `utf8mb4_0900_bin` on MySQL and `utf8mb4_nopad_bin` on
MariaDB across all five OAuth tables. PostgreSQL and SQLite use their default exact text equality.

## Consequences

Account IDs, public client IDs, pending IDs and hashes compare byte for byte on every supported database.
MySQL requires 8.0.17+ and MariaDB requires a `mariadb://` URL to select the MariaDB dialect.
