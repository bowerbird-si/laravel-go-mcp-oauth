package laravelmcpoauth

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/db"
)

// ClientMetadata holds a validated registration.
type ClientMetadata struct {
	// ClientID is the public client identifier.
	ClientID string
	// Name is the optional client-supplied name.
	Name *string
	// ClientURI is the optional application home page.
	ClientURI *string
	// LogoURI is the optional application logo.
	LogoURI *string
	// RedirectURIs are the allowed callbacks.
	RedirectURIs []string
	// Family is the classification used in connection lists.
	Family string
}

// Client is a stored registration.
type Client struct {
	ClientMetadata
	// ID is the internal registration ID.
	ID string
	// Registration is "dcr" or "cimd".
	Registration string
	// MetadataFetchedAt records when CIMD metadata was last stored.
	MetadataFetchedAt *time.Time
	// LastUsedAt records recent use by a connected account.
	LastUsedAt *time.Time
	// CreatedAt records when the registration was created.
	CreatedAt *time.Time
}

func (c Client) matchesRedirect(selected string) bool {
	for _, redirect := range c.RedirectURIs {
		if mcpoauth.MatchRedirectURI(redirect, selected) {
			return true
		}
	}
	return false
}

// Grant represents one account's approval of a client and scope set.
type Grant struct {
	// ID is the grant ID.
	ID string
	// ClientID is the internal registration ID.
	ClientID string
	// UserID is the application's account ID.
	UserID string
	// Family is the classification recorded at approval.
	Family string
	// Scopes are the approved permissions.
	Scopes []string
	// CreatedAt records when the grant was created.
	CreatedAt *time.Time
	// LastUsedAt records recent use.
	LastUsedAt *time.Time
	// RevokedAt records revocation, if any.
	RevokedAt *time.Time
}

// Authorization carries the redirect, PKCE, resource, and scope bindings.
type Authorization struct {
	// RedirectURI is the validated callback.
	RedirectURI string
	// CodeChallenge is its S256 PKCE challenge.
	CodeChallenge string
	// Resource identifies the protected server.
	Resource *string
	// Scopes are the requested permissions the server can grant.
	Scopes []string
}

// Pending is an authorization request awaiting a decision.
type Pending struct {
	// ID is the random approval identifier.
	ID string
	// ClientID is the internal registration ID.
	ClientID string
	// State is the optional value to echo to the client.
	State *string
	// Authorization holds the request bindings.
	Authorization Authorization
	// ExpiresAt is the deadline for a decision.
	ExpiresAt time.Time
}

type codeRecord struct {
	id            int64
	grantID       string
	authorization Authorization
	expiresAt     time.Time
	usedAt        *time.Time
}

type tokenRecord struct {
	id                                         int64
	grantID                                    string
	codeID                                     *int64
	accessExpiresAt                            time.Time
	refreshExpiresAt                           *time.Time
	replacedByID                               *int64
	rotatedAt, revokedAt, createdAt, updatedAt *time.Time
}

type tokenPair struct {
	accessHash       mcpoauth.Digest
	accessExpiresAt  time.Time
	refreshHash      *mcpoauth.Digest
	refreshExpiresAt *time.Time
}

type rowScanner interface {
	Scan(...any) error
}

type projection[T any] struct {
	native, raw []string
	scan        func(rowScanner) (T, error)
}

func readRows[T any](ctx context.Context, q *db.Query, p projection[T]) ([]T, error) {
	ctx = db.Writer(ctx)
	conn := db.From(ctx)
	if conn == nil {
		return nil, errors.New("OAuth database connection is unavailable")
	}
	q = storedColumns(conn.Dialect(), q, p.native, p.raw)
	stmt, args, err := q.ToSQL(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := conn.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []T
	for rows.Next() {
		record, err := p.scan(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	return records, rows.Err()
}

func readOne[T any](ctx context.Context, q *db.Query, p projection[T]) (*T, error) {
	records, err := readRows(ctx, q.Limit(1), p)
	if err != nil || len(records) == 0 {
		return nil, err
	}
	return &records[0], nil
}

type storedList []string

func (l *storedList) Scan(src any) error {
	raw, err := decodeText(src)
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(raw), l)
}

func listJSON(values []string) string {
	if values == nil {
		return "[]"
	}
	data, _ := json.Marshal(values)
	return string(data)
}

var clientProjection = projection[Client]{
	raw: []string{"id", "client_id", "registration", "name", "client_uri", "logo_uri", "redirect_uris",
		"family", "metadata_fetched_at", "last_used_at", "created_at"},
	scan: func(row rowScanner) (Client, error) {
		var id, publicID, registration, family storedText
		var name, uri, logo *storedText
		var redirects storedList
		var fetched, last, created *storedTime
		err := row.Scan(&id, &publicID, &registration, &name, &uri, &logo, &redirects, &family, &fetched, &last, &created)
		return Client{ID: string(id), Registration: string(registration), MetadataFetchedAt: timePointer(fetched),
			LastUsedAt: timePointer(last), CreatedAt: timePointer(created),
			ClientMetadata: ClientMetadata{ClientID: string(publicID), Name: textPointer(name), ClientURI: textPointer(uri),
				LogoURI: textPointer(logo), RedirectURIs: redirects, Family: string(family)}}, err
	},
}

var grantProjection = projection[Grant]{
	raw: []string{"user_id", "id", "mcp_oauth_client_id", "scopes", "family", "created_at", "last_used_at", "revoked_at"},
	scan: func(row rowScanner) (Grant, error) {
		var user string // database/sql also converts signed integer keys to decimal text.
		var id, client, family storedText
		var scopes storedList
		var created, last, revoked *storedTime
		err := row.Scan(&user, &id, &client, &scopes, &family, &created, &last, &revoked)
		if err == nil {
			_, err = decodeText(user)
		}
		return Grant{ID: string(id), ClientID: string(client), UserID: user, Family: string(family),
			Scopes: scopes, CreatedAt: timePointer(created), LastUsedAt: timePointer(last), RevokedAt: timePointer(revoked)}, err
	},
}

var pendingProjection = projection[Pending]{
	raw: []string{"id", "mcp_oauth_client_id", "state", "redirect_uri", "code_challenge", "resource", "scopes", "expires_at"},
	scan: func(row rowScanner) (Pending, error) {
		var id, client, redirect, challenge storedText
		var state, resource *storedText
		var scopes storedList
		var expires storedTime
		err := row.Scan(&id, &client, &state, &redirect, &challenge, &resource, &scopes, &expires)
		return Pending{ID: string(id), ClientID: string(client), State: textPointer(state), ExpiresAt: expires.Time,
			Authorization: Authorization{string(redirect), string(challenge), textPointer(resource), scopes}}, err
	},
}

var codeProjection = projection[codeRecord]{
	native: []string{"id"},
	raw:    []string{"mcp_grant_id", "redirect_uri", "code_challenge", "resource", "scopes", "expires_at", "used_at"},
	scan: func(row rowScanner) (codeRecord, error) {
		var id int64
		var grant, redirect, challenge storedText
		var resource *storedText
		var scopes storedList
		var expires storedTime
		var used *storedTime
		err := row.Scan(&id, &grant, &redirect, &challenge, &resource, &scopes, &expires, &used)
		return codeRecord{id: id, grantID: string(grant), expiresAt: expires.Time, usedAt: timePointer(used),
			authorization: Authorization{string(redirect), string(challenge), textPointer(resource), scopes}}, err
	},
}

var tokenProjection = projection[tokenRecord]{
	native: []string{"id", "mcp_authorization_code_id", "replaced_by_id"},
	raw:    []string{"mcp_grant_id", "access_expires_at", "refresh_expires_at", "rotated_at", "revoked_at", "created_at", "updated_at"},
	scan: func(row rowScanner) (tokenRecord, error) {
		var t tokenRecord
		var grant storedText
		var access storedTime
		var refresh, rotated, revoked, created, updated *storedTime
		err := row.Scan(&t.id, &t.codeID, &t.replacedByID, &grant, &access, &refresh, &rotated, &revoked, &created, &updated)
		t.grantID = string(grant)
		t.accessExpiresAt = access.Time
		t.refreshExpiresAt, t.rotatedAt, t.revokedAt = timePointer(refresh), timePointer(rotated), timePointer(revoked)
		t.createdAt, t.updatedAt = timePointer(created), timePointer(updated)
		return t, err
	},
}
