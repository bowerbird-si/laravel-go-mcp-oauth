package laravelmcpoauth

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/db"
)

type store struct {
	config         Config
	integerUserIDs bool
}

func (s store) table(suffix string) *db.Query {
	return db.Table(s.config.TablePrefix + suffix)
}

func (s store) row(suffix string, id any) *db.Query {
	return s.table(suffix).WhereEq("id", id)
}

func (s store) userKey(id string) (any, error) {
	if s.integerUserIDs {
		return strconv.ParseInt(id, 10, 64)
	}
	if !utf8.ValidString(id) {
		return nil, errors.New("invalid OAuth account ID")
	}
	return id, nil
}

func writeTx[T any](ctx context.Context, fn func(context.Context) (T, error)) (T, error) {
	return db.TransactionValueWithAttempts(db.Writer(ctx), 3, fn)
}

func (s store) findClient(ctx context.Context, publicID string) (*Client, error) {
	client, err := readOne(ctx, s.table(clientsTable).WhereEq("client_id", publicID), clientProjection)
	if client != nil && client.ClientID != publicID {
		return nil, nil
	}
	return client, err
}

func clientValues(metadata ClientMetadata, registration string, now time.Time) db.Values {
	return db.Values{
		"id": mcpoauth.NewULID(now), "client_id": metadata.ClientID, "registration": registration,
		"name": metadata.Name, "client_uri": metadata.ClientURI, "logo_uri": metadata.LogoURI,
		"redirect_uris": listJSON(metadata.RedirectURIs), "family": metadata.Family,
		"created_at": now, "updated_at": now,
	}
}

func (s store) insertDCRClient(ctx context.Context, metadata ClientMetadata, now time.Time) (string, error) {
	values := clientValues(metadata, "dcr", now)
	return values["id"].(string), s.table(clientsTable).Insert(db.Writer(ctx), values)
}

func (s store) refreshCIMDClient(ctx context.Context, observed *Client, metadata ClientMetadata, now time.Time) (*Client, error) {
	return writeTx(ctx, func(ctx context.Context) (*Client, error) {
		clients := s.table(clientsTable)
		query := clients.WhereEq("client_id", metadata.ClientID).WhereEq("registration", "cimd")
		if observed == nil {
			values := clientValues(metadata, "cimd", now)
			values["metadata_fetched_at"] = now
			inserted, err := clients.InsertOrIgnore(ctx, values)
			if err != nil {
				return nil, err
			}
			if inserted == 1 {
				return readOne(ctx, s.row(clientsTable, values["id"]), clientProjection)
			}
		}
		current, err := readOne(ctx, query.LockForUpdate(), clientProjection)
		if current == nil || err != nil {
			return nil, err
		}

		updates := db.Values{
			"updated_at":          now,
			"metadata_fetched_at": metadataVersion(current.MetadataFetchedAt, now),
		}
		sameVersion := observed != nil && current.ID == observed.ID &&
			sameTime(current.MetadataFetchedAt, observed.MetadataFetchedAt)
		switch {
		case sameVersion:
			updates["name"] = metadata.Name
			updates["client_uri"] = metadata.ClientURI
			updates["logo_uri"] = metadata.LogoURI
			updates["family"] = metadata.Family
			updates["redirect_uris"] = listJSON(metadata.RedirectURIs)
		case len(current.RedirectURIs) == 0:
			return current, nil
		default:
			callbacks := slices.DeleteFunc(current.RedirectURIs, func(uri string) bool {
				return !slices.Contains(metadata.RedirectURIs, uri)
			})
			updates["redirect_uris"] = listJSON(callbacks)
		}
		if _, err := query.Update(ctx, updates); err != nil {
			return nil, err
		}
		return readOne(ctx, query, clientProjection)
	})
}

func (s store) invalidateCIMDClient(ctx context.Context, publicID string, now time.Time) error {
	return db.TransactionWithAttempts(db.Writer(ctx), 3, func(ctx context.Context) error {
		clients := s.table(clientsTable)
		values := clientValues(ClientMetadata{ClientID: publicID, Family: "other"}, "cimd", now)
		values["metadata_fetched_at"] = now
		inserted, err := clients.InsertOrIgnore(ctx, values)
		if err != nil || inserted == 1 {
			return err
		}
		row := clients.WhereEq("client_id", publicID).WhereEq("registration", "cimd")
		current, err := readOne(ctx, row.LockForUpdate(), clientProjection)
		if current == nil || err != nil {
			return err
		}
		_, err = row.Update(ctx, db.Values{"redirect_uris": "[]", "updated_at": now,
			"metadata_fetched_at": metadataVersion(current.MetadataFetchedAt, now)})
		return err
	})
}

func metadataVersion(previous *time.Time, now time.Time) time.Time {
	if previous == nil {
		return now
	}
	// A second advances even a shared schema that stores whole seconds.
	if next := previous.Add(time.Second); next.After(now) {
		return next
	}
	return now
}

func sameTime(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}

func (s store) activeGrant(id string) *db.Query {
	return s.row(grantsTable, id).WhereNull("revoked_at")
}

func (s store) createOrReuseGrant(ctx context.Context, user, client, family string, scopes []string, now time.Time) (*Grant, error) {
	return writeTx(ctx, func(ctx context.Context) (*Grant, error) {
		locked, err := readOne(ctx, s.row(clientsTable, client).LockForUpdate(), clientProjection)
		if err != nil {
			return nil, err
		}
		if locked == nil {
			return nil, errors.New("OAuth client no longer exists")
		}
		return s.reuseGrant(ctx, user, client, family, scopes, now)
	})
}

// reuseGrant requires the client row lock so competing approvals serialize.
func (s store) reuseGrant(ctx context.Context, user, client, family string, scopes []string, now time.Time) (*Grant, error) {
	key, err := s.userKey(user)
	if err != nil {
		return nil, err
	}
	candidates := s.table(grantsTable).WhereEq("mcp_oauth_client_id", client).
		WhereEq("user_id", key).WhereNull("revoked_at").OrderBy("id").LockForUpdate()
	found, err := readRows(ctx, candidates, grantProjection)
	if err != nil {
		return nil, err
	}
	for i := range found {
		if mcpoauth.SameScopeSet(found[i].Scopes, scopes) {
			return &found[i], nil
		}
	}
	id := mcpoauth.NewULID(now)
	if err := s.table(grantsTable).Insert(ctx, db.Values{
		"id": id, "mcp_oauth_client_id": client, "user_id": key,
		"scopes": listJSON(scopes), "family": family, "created_at": now, "updated_at": now,
	}); err != nil {
		return nil, err
	}
	grant := &Grant{ID: id, ClientID: client, UserID: user, Family: family, Scopes: slices.Clone(scopes), CreatedAt: &now}
	return grant, dispatchAfterCommit(ctx, GrantCreated{GrantID: id})
}

func (s store) insertPending(ctx context.Context, client string, authorization Authorization, state *string, expires, now time.Time) (string, error) {
	id := mcpoauth.RandomID()
	err := s.table(pendingTable).Insert(db.Writer(ctx), db.Values{
		"id": id, "mcp_oauth_client_id": client, "redirect_uri": authorization.RedirectURI,
		"state": state, "code_challenge": authorization.CodeChallenge, "scopes": listJSON(authorization.Scopes),
		"resource": authorization.Resource, "expires_at": expires, "created_at": now, "updated_at": now,
	})
	return id, err
}

func (s store) livePending(ctx context.Context, id string, now time.Time) (*Pending, *Client, error) {
	pending, err := readOne(ctx, s.row(pendingTable, id), pendingProjection)
	if err != nil || pending == nil || !pending.ExpiresAt.After(now) {
		return nil, nil, err
	}
	client, err := readOne(ctx, s.row(clientsTable, pending.ClientID), clientProjection)
	if err != nil || client == nil || !client.matchesRedirect(pending.Authorization.RedirectURI) {
		return nil, nil, err
	}
	return pending, client, nil
}

type approval struct {
	user, family string
	codeHash     mcpoauth.Digest
	expires      time.Time
}

type pendingDecision struct {
	pending Pending
	grant   *Grant
}

func (s store) decidePending(ctx context.Context, id string, approve *approval, now time.Time, onGrant func(context.Context, Grant) error) (*pendingDecision, error) {
	return writeTx(ctx, func(ctx context.Context) (*pendingDecision, error) {
		row := s.row(pendingTable, id)
		pending, err := readOne(ctx, row.LockForUpdate(), pendingProjection)
		if err != nil || pending == nil || !pending.ExpiresAt.After(now) {
			return nil, err
		}
		client, err := readOne(ctx, s.row(clientsTable, pending.ClientID).LockForUpdate(), clientProjection)
		if err != nil {
			return nil, err
		}
		if _, err := row.Delete(ctx); err != nil {
			return nil, err
		}
		if client == nil || !client.matchesRedirect(pending.Authorization.RedirectURI) {
			return nil, nil
		}
		result := &pendingDecision{pending: *pending}
		if approve == nil {
			return result, nil
		}
		a := pending.Authorization
		result.grant, err = s.reuseGrant(ctx, approve.user, client.ID, approve.family, a.Scopes, now)
		if err != nil {
			return nil, err
		}
		err = s.table(codesTable).Insert(ctx, db.Values{
			"mcp_grant_id": result.grant.ID, "code_hash": approve.codeHash.Hex(),
			"redirect_uri": a.RedirectURI, "code_challenge": a.CodeChallenge,
			"scopes": listJSON(a.Scopes), "resource": a.Resource,
			"expires_at": approve.expires, "created_at": now, "updated_at": now,
		})
		if err == nil && onGrant != nil {
			err = db.AfterCommit(ctx, func(ctx context.Context) error { return onGrant(ctx, *result.grant) })
		}
		return result, err
	})
}

func (s store) exchangeCode(ctx context.Context, digest mcpoauth.Digest, now time.Time, issue func(codeRecord, Grant) *tokenPair) (bool, error) {
	return writeTx(ctx, func(ctx context.Context) (bool, error) {
		row := s.table(codesTable).WhereEq("code_hash", digest.Hex())
		code, err := readOne(ctx, row.LockForUpdate(), codeProjection)
		if code == nil || err != nil {
			return false, err
		}
		if code.usedAt != nil {
			_, err := readOne(ctx, s.activeGrant(code.grantID).LockForUpdate(), grantProjection)
			if err != nil {
				return false, err
			}
			return false, s.revokeTokens(ctx, s.table(tokensTable).WhereEq("mcp_authorization_code_id", code.id), now)
		}
		if _, err := row.Update(ctx, db.Values{"used_at": now, "updated_at": now}); err != nil {
			return false, err
		}
		if !code.expiresAt.After(now) {
			return false, nil
		}
		seen, err := readOne(ctx, s.activeGrant(code.grantID), grantProjection)
		if seen == nil || err != nil {
			return false, err
		}
		client, err := readOne(ctx, s.row(clientsTable, seen.ClientID).LockForUpdate(), clientProjection)
		if client == nil || err != nil || !client.matchesRedirect(code.authorization.RedirectURI) {
			return false, err
		}
		grant, err := readOne(ctx, s.activeGrant(code.grantID).LockForUpdate(), grantProjection)
		if grant == nil || err != nil || grant.ClientID != client.ID {
			return false, err
		}
		pair := issue(*code, *grant)
		if pair == nil {
			return false, nil
		}
		_, err = s.insertPair(ctx, grant.ID, &code.id, *pair, now)
		return err == nil, err
	})
}

func (s store) insertPair(ctx context.Context, grant string, code *int64, pair tokenPair, now time.Time) (int64, error) {
	var refresh any
	if pair.refreshHash != nil {
		refresh = pair.refreshHash.Hex()
	}
	return s.table(tokensTable).InsertGetID(db.Writer(ctx), db.Values{
		"mcp_grant_id": grant, "mcp_authorization_code_id": code, "access_hash": pair.accessHash.Hex(),
		"access_expires_at": pair.accessExpiresAt, "refresh_hash": refresh, "refresh_expires_at": pair.refreshExpiresAt,
		"created_at": now, "updated_at": now,
	})
}

func (s store) findToken(ctx context.Context, column string, digest mcpoauth.Digest) (*tokenRecord, error) {
	return readOne(ctx, s.table(tokensTable).WhereEq(column, digest.Hex()), tokenProjection)
}

func (s store) rotateRefresh(ctx context.Context, observed tokenRecord, now time.Time, issue func(Grant) *tokenPair) (bool, error) {
	return writeTx(ctx, func(ctx context.Context) (bool, error) {
		grant, err := readOne(ctx, s.activeGrant(observed.grantID).LockForUpdate(), grantProjection)
		if grant == nil || err != nil {
			return false, err
		}
		row := s.row(tokensTable, observed.id)
		token, err := readOne(ctx, row.LockForUpdate(), tokenProjection)
		if token == nil || err != nil {
			return false, err
		}
		if !sameTime(token.rotatedAt, observed.rotatedAt) || !sameInt(token.replacedByID, observed.replacedByID) ||
			token.refreshExpiresAt == nil || !token.refreshExpiresAt.After(now) {
			return false, nil
		}
		pair := issue(*grant)
		if pair == nil {
			return false, nil
		}
		switch {
		case token.rotatedAt != nil:
			elapsed := now.Sub(*token.rotatedAt)
			unused := false
			if elapsed >= 0 && elapsed <= time.Duration(s.config.RefreshGraceSeconds)*time.Second {
				unused, err = s.revokeSuccessor(ctx, *token, now)
				if err != nil {
					return false, err
				}
			}
			if !unused {
				return false, s.replayRefresh(ctx, *token, now)
			}
		case token.revokedAt != nil:
			return false, s.replayRefresh(ctx, *token, now)
		default:
			if _, err := row.Update(ctx, db.Values{"rotated_at": now, "revoked_at": now}); err != nil {
				return false, err
			}
		}
		id, err := s.insertPair(ctx, grant.ID, token.codeID, *pair, now)
		if err != nil {
			return false, err
		}
		_, err = row.Update(ctx, db.Values{"replaced_by_id": id, "updated_at": now})
		return err == nil, err
	})
}

func sameInt(a, b *int64) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

func (s store) revokeSuccessor(ctx context.Context, token tokenRecord, now time.Time) (bool, error) {
	if token.replacedByID == nil {
		return false, nil
	}
	row := s.row(tokensTable, *token.replacedByID).WhereEq("mcp_grant_id", token.grantID)
	successor, err := readOne(ctx, row.LockForUpdate(), tokenProjection)
	if successor == nil || err != nil {
		return false, err
	}
	if successor.revokedAt != nil || successor.rotatedAt != nil ||
		successor.createdAt == nil || successor.updatedAt == nil || !successor.updatedAt.Equal(*successor.createdAt) {
		return false, nil
	}
	return true, s.revokeTokens(ctx, row, now)
}

func (s store) replayRefresh(ctx context.Context, token tokenRecord, now time.Time) error {
	if _, err := s.revokeOne(ctx, s.activeGrant(token.grantID), token.grantID, ReasonReplay, now); err != nil {
		return err
	}
	return dispatchAfterCommit(ctx, RefreshTokenReplayed{GrantID: token.grantID, TokenID: token.id})
}

func (s store) revokeTokens(ctx context.Context, q *db.Query, now time.Time) error {
	_, err := q.WhereNull("revoked_at").Update(ctx, db.Values{"revoked_at": now, "updated_at": now})
	return err
}

func (s store) revokeOne(ctx context.Context, q *db.Query, id string, reason RevocationReason, now time.Time) (bool, error) {
	count, err := q.Update(ctx, db.Values{"revoked_at": now, "updated_at": now})
	if count == 0 || err != nil {
		return false, err
	}
	if err := s.revokeTokens(ctx, s.table(tokensTable).WhereEq("mcp_grant_id", id), now); err != nil {
		return false, err
	}
	return true, dispatchAfterCommit(ctx, GrantRevoked{GrantID: id, Reason: reason})
}

func (s store) revoke(ctx context.Context, id, user string, now time.Time) (bool, error) {
	key, err := s.userKey(user)
	if err != nil {
		return false, err
	}
	return writeTx(ctx, func(ctx context.Context) (bool, error) {
		return s.revokeOne(ctx, s.activeGrant(id).WhereEq("user_id", key), id, ReasonUser, now)
	})
}

func (s store) revokeAll(ctx context.Context, user string, now time.Time) (int, error) {
	key, err := s.userKey(user)
	if err != nil {
		return 0, err
	}
	return writeTx(ctx, func(ctx context.Context) (int, error) {
		query := s.table(grantsTable).WhereEq("user_id", key).WhereNull("revoked_at").OrderBy("id")
		grants, err := readRows(ctx, query.LockForUpdate(), grantProjection)
		if err != nil {
			return 0, err
		}
		for _, grant := range grants {
			if _, err := s.revokeOne(ctx, s.activeGrant(grant.ID), grant.ID, ReasonApplication, now); err != nil {
				return 0, err
			}
		}
		return len(grants), nil
	})
}

func (s store) revokeLiveTokenGrant(ctx context.Context, digest mcpoauth.Digest, clientID string, now time.Time) error {
	q := s.table(tokensTable).WhereGroup(func(q *db.Query) *db.Query {
		return q.WhereEq("access_hash", digest.Hex()).OrWhereEq("refresh_hash", digest.Hex())
	})
	seen, err := readOne(ctx, q, tokenProjection)
	if seen == nil || err != nil {
		return err
	}
	_, err = writeTx(ctx, func(ctx context.Context) (bool, error) {
		active := s.activeGrant(seen.grantID).WhereEq("mcp_oauth_client_id", clientID)
		grant, err := readOne(ctx, active.LockForUpdate(), grantProjection)
		if grant == nil || err != nil {
			return false, err
		}
		access, err := readOne(ctx, q.WhereEq("id", seen.id).WhereEq("access_hash", digest.Hex()).LockForUpdate(), tokenProjection)
		if err != nil {
			return false, err
		}
		if access != nil && access.revokedAt == nil && access.accessExpiresAt.After(now) {
			return s.revokeOne(ctx, active, grant.ID, ReasonUser, now)
		}
		refresh, err := readOne(ctx, q.WhereEq("id", seen.id).WhereEq("refresh_hash", digest.Hex()).LockForUpdate(), tokenProjection)
		if refresh == nil || err != nil || refresh.revokedAt != nil ||
			refresh.refreshExpiresAt == nil || !refresh.refreshExpiresAt.After(now) {
			return false, err
		}
		return s.revokeOne(ctx, active, grant.ID, ReasonUser, now)
	})
	return err
}

func accessLive(t *tokenRecord, now time.Time) bool {
	return t != nil && t.revokedAt == nil && t.accessExpiresAt.After(now)
}

func accessTouchDue(t *tokenRecord, cutoff time.Time) bool {
	return t.updatedAt == nil || sameTime(t.updatedAt, t.createdAt) || !t.updatedAt.After(cutoff)
}

func (s store) touchAccess(ctx context.Context, seen tokenRecord, now time.Time) (bool, error) {
	cutoff := now.Add(-5 * time.Minute)
	row := s.row(tokensTable, seen.id)
	if !accessTouchDue(&seen, cutoff) {
		current, err := readOne(ctx, row.WhereExists(s.activeGrant(seen.grantID)), tokenProjection)
		if err != nil || !accessLive(current, now) || !accessTouchDue(current, cutoff) {
			return accessLive(current, now), err
		}
	}
	type usage struct {
		live   bool
		client string
	}
	touched, err := writeTx(ctx, func(ctx context.Context) (usage, error) {
		grant, err := readOne(ctx, s.activeGrant(seen.grantID).LockForUpdate(), grantProjection)
		if grant == nil || err != nil {
			return usage{}, err
		}
		current, err := readOne(ctx, row.LockForUpdate(), tokenProjection)
		if err != nil || !accessLive(current, now) {
			return usage{}, err
		}
		if !accessTouchDue(current, cutoff) {
			return usage{live: true}, nil
		}
		mark := now
		if current.createdAt != nil && mark.Before(current.createdAt.Add(time.Second)) {
			mark = current.createdAt.Add(time.Second)
		}
		if _, err := row.Update(ctx, db.Values{"updated_at": mark}); err != nil {
			return usage{}, err
		}
		if grant.LastUsedAt == nil || !grant.LastUsedAt.After(cutoff) {
			if _, err := s.row(grantsTable, grant.ID).Update(ctx, db.Values{"last_used_at": now, "updated_at": now}); err != nil {
				return usage{}, err
			}
		}
		return usage{true, grant.ClientID}, nil
	})
	if err != nil || touched.client == "" {
		return touched.live, err
	}
	// Approvals lock the client before the grant, so update the client after
	// the grant transaction releases its locks.
	err = db.AfterCommit(ctx, func(ctx context.Context) error {
		return s.touchClient(ctx, touched.client, now, cutoff)
	})
	return touched.live, err
}

func (s store) touchClient(ctx context.Context, id string, now, cutoff time.Time) error {
	return db.TransactionWithAttempts(db.Writer(ctx), 3, func(ctx context.Context) error {
		row := s.row(clientsTable, id)
		client, err := readOne(ctx, row.LockForUpdate(), clientProjection)
		if client == nil || err != nil || client.LastUsedAt != nil && client.LastUsedAt.After(cutoff) {
			return err
		}
		_, err = row.Update(ctx, db.Values{"last_used_at": now, "updated_at": now})
		return err
	})
}
