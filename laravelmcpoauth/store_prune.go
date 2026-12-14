package laravelmcpoauth

import (
	"context"
	"time"

	"go.laravel.com/db"
)

type pruneCounts struct {
	pending, codes, tokens, grants, clients int64
}

func (s store) prune(ctx context.Context, now time.Time) (pruneCounts, error) {
	tokenCutoff := now.AddDate(0, 0, -30)
	grantCutoff := now.AddDate(0, 0, -s.config.RetentionDays)
	metadataCutoff := now.Add(-time.Duration(s.config.MetadataCacheHours) * time.Hour).
		Add(-time.Duration(s.config.MetadataMaxStaleHours) * time.Hour)

	var counts pruneCounts
	var err error
	counts.pending, err = pruneBatch(ctx, s.table(pendingTable), pendingProjection,
		func(p Pending) string { return p.ID },
		func(_ context.Context, p Pending) (bool, error) { return !p.ExpiresAt.After(now), nil }, nil)
	if err != nil {
		return counts, err
	}
	counts.codes, err = pruneBatch(ctx, s.table(codesTable), codeProjection,
		func(c codeRecord) int64 { return c.id },
		func(_ context.Context, c codeRecord) (bool, error) { return !c.expiresAt.After(now), nil }, nil,
		s.deleteUnusedCodes)
	if err != nil {
		return counts, err
	}
	counts.tokens, err = pruneBatch(ctx, s.table(tokensTable), tokenProjection,
		func(t tokenRecord) int64 { return t.id },
		func(_ context.Context, t tokenRecord) (bool, error) {
			return !t.accessExpiresAt.After(tokenCutoff) &&
				(t.refreshExpiresAt == nil || !t.refreshExpiresAt.After(tokenCutoff)), nil
		}, nil)
	if err != nil {
		return counts, err
	}
	counts.grants, err = pruneBatch(ctx, s.table(grantsTable).WhereNotNull("revoked_at"), grantProjection,
		func(g Grant) string { return g.ID },
		func(_ context.Context, g Grant) (bool, error) {
			return g.RevokedAt != nil && !g.RevokedAt.After(grantCutoff), nil
		}, func(ctx context.Context, id string) error {
			return dispatchAfterCommit(ctx, GrantRevoked{GrantID: id, Reason: ReasonPrune})
		})
	if err != nil {
		return counts, err
	}
	counts.clients, err = pruneBatch(ctx, s.table(clientsTable), clientProjection,
		func(c Client) string { return c.ID },
		func(ctx context.Context, c Client) (bool, error) {
			stale := c.Registration == "dcr" && c.CreatedAt != nil && !c.CreatedAt.After(tokenCutoff) ||
				c.Registration == "cimd" && c.MetadataFetchedAt != nil && c.MetadataFetchedAt.Before(metadataCutoff)
			return stale, nil
		}, nil, func(ctx context.Context, id string) (bool, error) {
			// A locked client cannot acquire new FK references. Read the
			// existing dependents with current reads on InnoDB as well.
			for _, table := range []string{grantsTable, pendingTable} {
				query := s.table(table).WhereEq("mcp_oauth_client_id", id)
				dialect := db.From(ctx).Dialect()
				if dialect == db.MySQL || dialect == db.MariaDB {
					query = query.LockForUpdate()
				}
				exists, err := query.Exists(ctx)
				if err != nil || exists {
					return false, err
				}
			}
			return true, nil
		})
	return counts, err
}

func (s store) deleteUnusedCodes(ctx context.Context, id int64) (bool, error) {
	// pruneBatch already holds the code row lock. Use a current read of the
	// dependents on InnoDB so a surviving token keeps the code available for replay.
	tokens := s.table(tokensTable).Select("id").
		WhereColumn("mcp_authorization_code_id", "=", s.config.TablePrefix+codesTable+".id")
	if dialect := db.From(ctx).Dialect(); dialect == db.MySQL || dialect == db.MariaDB {
		tokens = tokens.LockForUpdate()
	}
	return s.row(codesTable, id).WhereNotExists(tokens).Exists(ctx)
}

// pruneBatch reads each bounded page, then locks and rechecks its candidates.
func pruneBatch[T any, ID string | int64](
	ctx context.Context,
	query *db.Query,
	columns projection[T],
	id func(T) ID,
	expired func(context.Context, T) (bool, error),
	afterDelete func(context.Context, ID) error,
	checkDelete ...func(context.Context, ID) (bool, error),
) (int64, error) {
	ctx = db.Writer(ctx)
	highest, err := readOne(ctx, query.OrderByDesc("id"), columns)
	if highest == nil || err != nil {
		return 0, err
	}
	base := query.WhereLe("id", id(*highest)).OrderBy("id")
	pageQuery := base
	var count int64
	for {
		page, err := readRows(ctx, pageQuery.Limit(500), columns)
		if len(page) == 0 || err != nil {
			return count, err
		}
		candidates := make([]ID, 0, len(page))
		for _, record := range page {
			stale, err := expired(ctx, record)
			if err != nil {
				return count, err
			}
			if stale {
				candidates = append(candidates, id(record))
			}
		}
		pageQuery = base.WhereGt("id", id(page[len(page)-1]))
		if len(candidates) == 0 {
			continue
		}
		deleted, err := writeTx(ctx, func(ctx context.Context) (int64, error) {
			locked, err := readRows(ctx, base.WhereIn("id", candidates).LockForUpdate(), columns)
			if err != nil {
				return 0, err
			}
			deletable := make([]ID, 0, len(locked))
			for _, record := range locked {
				ok, err := expired(ctx, record)
				if err != nil {
					return 0, err
				}
				if ok && len(checkDelete) != 0 {
					ok, err = checkDelete[0](ctx, id(record))
					if err != nil {
						return 0, err
					}
				}
				if ok {
					deletable = append(deletable, id(record))
				}
			}
			if len(deletable) == 0 {
				return 0, nil
			}
			deleted, err := query.WhereIn("id", deletable).Delete(ctx)
			if err != nil {
				return 0, err
			}
			if afterDelete != nil {
				for _, key := range deletable {
					if err := afterDelete(ctx, key); err != nil {
						return 0, err
					}
				}
			}
			return deleted, nil
		})
		count += deleted
		if err != nil {
			return count, err
		}
	}
}
