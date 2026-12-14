package laravelmcpoauth

import (
	"context"

	"go.laravel.com/db"
)

const (
	clientsTable = "oauth_clients"
	grantsTable  = "grants"
	pendingTable = "authorization_requests"
	codesTable   = "authorization_codes"
	tokensTable  = "tokens"
)

// Migrations returns the five shared OAuth schema migrations for tablePrefix.
func Migrations(tablePrefix string) ([]db.Migration, error) {
	if err := validateTablePrefix(tablePrefix); err != nil {
		return nil, err
	}
	name := func(suffix string) string { return tablePrefix + suffix }
	migration := func(id, table string, define func(*db.Blueprint, db.Dialect)) db.Migration {
		return db.Migration{Name: id, Run: func(ctx context.Context) error {
			conn := db.From(ctx)
			dialect := conn.Dialect()
			mysql := dialect == db.MySQL || dialect == db.MariaDB
			return conn.Schema().Create(ctx, name(table), func(b *db.Blueprint) {
				if mysql {
					b.Charset("utf8mb4")
					collation := "utf8mb4_0900_bin"
					if dialect == db.MariaDB {
						collation = "utf8mb4_nopad_bin"
					}
					b.Collation(collation)
				}
				define(b, dialect)
			})
		}}
	}
	return []db.Migration{
		migration("2026_12_04_000001_create_mcp_oauth_clients_table", clientsTable, func(b *db.Blueprint, dialect db.Dialect) {
			oauthULID(b, dialect, "id").Primary()
			b.String("client_id").Length(512)
			b.Unique("client_id").Name(name("oauth_client_id_unique"))
			b.String("registration").Length(8)
			b.String("name").Length(120).Nullable()
			b.String("client_uri").Length(512).Nullable()
			b.String("logo_uri").Length(512).Nullable()
			b.JSON("redirect_uris")
			b.String("family").Length(32)
			b.Timestamp("metadata_fetched_at").Nullable()
			b.Timestamp("last_used_at").Nullable()
			b.Timestamps()
		}),
		migration("2026_12_04_000002_create_mcp_grants_table", grantsTable, func(b *db.Blueprint, dialect db.Dialect) {
			oauthULID(b, dialect, "id").Primary()
			oauthULID(b, dialect, "mcp_oauth_client_id").References(name(clientsTable)).Name(name("grant_client_fk")).CascadeOnDelete()
			if dialect != db.MySQL && dialect != db.MariaDB {
				b.Index("mcp_oauth_client_id").Name(name("grant_client_idx"))
			}
			b.String("user_id")
			b.JSON("scopes")
			b.String("family").Length(32)
			b.Timestamp("last_used_at").Nullable()
			b.Timestamp("revoked_at").Nullable()
			b.Timestamps()
			b.Index("user_id", "revoked_at").Name(name("grant_user_revoked_idx"))
		}),
		migration("2026_12_04_000003_create_mcp_authorization_requests_table", pendingTable, func(b *db.Blueprint, dialect db.Dialect) {
			oauthULID(b, dialect, "id").Primary()
			oauthULID(b, dialect, "mcp_oauth_client_id").References(name(clientsTable)).Name(name("request_client_fk")).CascadeOnDelete()
			if dialect != db.MySQL && dialect != db.MariaDB {
				b.Index("mcp_oauth_client_id").Name(name("request_client_idx"))
			}
			b.Text("redirect_uri")
			b.Text("state").Nullable()
			b.String("code_challenge").Length(128)
			b.JSON("scopes")
			b.String("resource").Length(512).Nullable()
			b.Timestamp("expires_at")
			b.Index("expires_at").Name(name("request_expiry_idx"))
			b.Timestamps()
		}),
		migration("2026_12_04_000004_create_mcp_authorization_codes_table", codesTable, func(b *db.Blueprint, dialect db.Dialect) {
			b.ID()
			b.Char("code_hash").Length(64)
			b.Unique("code_hash").Name(name("code_hash_unique"))
			oauthULID(b, dialect, "mcp_grant_id").References(name(grantsTable)).Name(name("code_grant_fk")).CascadeOnDelete()
			b.Text("redirect_uri")
			b.String("code_challenge").Length(128)
			b.String("resource").Length(512).Nullable()
			b.JSON("scopes")
			b.Timestamp("expires_at")
			b.Index("expires_at").Name(name("code_expiry_idx"))
			b.Timestamp("used_at").Nullable()
			b.Timestamps()
		}),
		migration("2026_12_04_000005_create_mcp_tokens_table", tokensTable, func(b *db.Blueprint, dialect db.Dialect) {
			b.ID()
			oauthULID(b, dialect, "mcp_grant_id").References(name(grantsTable)).Name(name("token_grant_fk")).CascadeOnDelete()
			b.ForeignID("mcp_authorization_code_id").Nullable().References(name(codesTable)).Name(name("token_code_fk")).NullOnDelete()
			b.Char("access_hash").Length(64)
			b.Unique("access_hash").Name(name("token_access_unique"))
			b.Timestamp("access_expires_at")
			b.Char("refresh_hash").Length(64).Nullable()
			b.Unique("refresh_hash").Name(name("token_refresh_unique"))
			b.Timestamp("refresh_expires_at").Nullable()
			b.BigInteger("replaced_by_id").Unsigned().Nullable()
			b.Timestamp("rotated_at").Nullable()
			b.Timestamp("revoked_at").Nullable()
			b.Timestamps()
			b.Index("refresh_expires_at").Name(name("token_expiry_idx"))
		}),
	}, nil
}

func oauthULID(b *db.Blueprint, dialect db.Dialect, name string) *db.Column {
	if dialect == db.Postgres {
		return b.String(name).Length(26)
	}
	return b.ULID(name)
}
