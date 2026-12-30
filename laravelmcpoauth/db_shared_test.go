package laravelmcpoauth

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	laravel "go.laravel.com"
	"go.laravel.com/date"
	"go.laravel.com/db"
)

func TestSharedDatabase(t *testing.T) {
	for _, backend := range []struct{ name, variable string }{
		{"sqlite", ""}, {"postgres", "TEST_POSTGRES_URL"}, {"mysql", "TEST_MYSQL_URL"},
		{"mariadb", "TEST_MARIADB_URL"},
	} {
		t.Run(backend.name, func(t *testing.T) {
			database := ""
			if backend.variable != "" {
				database = os.Getenv(backend.variable)
				if database == "" {
					t.Skipf("%s is unset", backend.variable)
				}
			}
			prefix := "suite_" + strings.ToLower(mcpoauth.NewRandomULID()) + "_"
			h := openHarness(t, database, nil, WithConfig(func(c *Config) { c.TablePrefix = prefix }))
			t.Cleanup(func() {
				ctx := h.app.Context(context.Background())
				for _, table := range []string{tokensTable, codesTable, pendingTable, grantsTable, clientsTable} {
					if err := db.From(ctx).Schema().DropIfExists(ctx, prefix+table); err != nil {
						t.Errorf("clean up test table %s: %v", table, err)
					}
				}
			})
			testConcurrentStorage(t, h)
			testCodeRetention(t, h)
			testExactAccounts(t, h)
			testExactClients(t, h)
			testRefreshGraceRequiresUsageTimestamps(t, h)
		})
	}
}

func testConcurrentStorage(t *testing.T, h harness) {
	t.Helper()
	ctx := h.ctx
	s := serviceFrom(ctx).store
	now := date.Now(ctx)
	client, err := s.insertDCRClient(ctx, ClientMetadata{
		ClientID: "race-client", RedirectURIs: []string{testCallback}, Family: "other",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	scope := []string{"mcp", "offline_access"}
	authorization := Authorization{RedirectURI: testCallback, CodeChallenge: testChallenge, Scopes: scope}
	id, err := s.insertPending(ctx, client, authorization, nil, now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	digest := mcpoauth.DigestToken("fixture-code")
	decided := parallelClaims(t, 6, func() (bool, error) {
		decision, err := s.decidePending(ctx, id, &approval{
			user: "race-account", family: "other", codeHash: digest, expires: now.Add(time.Minute),
		}, now, nil)
		return decision != nil, err
	})
	if decided != 1 {
		t.Fatalf("%d approvals succeeded", decided)
	}

	pair, issued := newPair(s.config, scope, now)
	exchanged := parallelClaims(t, 6, func() (bool, error) {
		return s.exchangeCode(ctx, digest, now, func(codeRecord, Grant) *tokenPair { return &pair })
	})
	if exchanged != 1 {
		t.Fatalf("%d code exchanges succeeded", exchanged)
	}
	replayed, err := s.findToken(ctx, "access_hash", mcpoauth.DigestToken(issued.access.Expose()))
	if err != nil || replayed == nil || replayed.revokedAt == nil {
		t.Fatalf("code replay did not revoke token: %v", err)
	}
	counts, err := s.prune(ctx, now.Add(2*time.Minute))
	if err != nil || counts.codes != 0 {
		t.Fatalf("pruning did not retain the code referenced by a revoked token: %+v / %v", counts, err)
	}

	tokens, err := Testing(ctx).TokenFor(testUser{"refresh-account"})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := s.findToken(ctx, "refresh_hash", mcpoauth.DigestToken(tokens.Refresh))
	if err != nil || observed == nil {
		t.Fatalf("fixture refresh missing: %v", err)
	}
	rotated := parallelClaims(t, 6, func() (bool, error) {
		return s.rotateRefresh(ctx, *observed, now, func(grant Grant) *tokenPair {
			next, _ := newPair(s.config, grant.Scopes, now)
			return &next
		})
	})
	if rotated != 1 {
		t.Fatalf("%d concurrent refreshes succeeded", rotated)
	}

	var mu sync.Mutex
	ids := make(map[string]bool)
	reused := parallelClaims(t, 6, func() (bool, error) {
		grant, err := s.createOrReuseGrant(ctx, "reuse-account", client, "other", scope, now)
		if grant != nil {
			mu.Lock()
			ids[grant.ID] = true
			mu.Unlock()
		}
		return grant != nil, err
	})
	if reused != 6 || len(ids) != 1 {
		t.Fatalf("%d grants found with %d distinct IDs", reused, len(ids))
	}
	if _, err := s.createOrReuseGrant(ctx, "reuse-account", client, "other", []string{"mcp"}, now); err != nil {
		t.Fatal(err)
	}
	connections, err := Connections(ctx, testUser{"reuse-account"})
	if err != nil || len(connections) != 2 {
		t.Fatalf("different scope sets shared a grant: %d / %v", len(connections), err)
	}
}

func testCodeRetention(t *testing.T, h harness) {
	t.Helper()
	ctx := h.ctx
	s := serviceFrom(ctx).store
	now := date.Now(ctx)
	client, err := s.insertDCRClient(ctx, ClientMetadata{
		ClientID: "retention-client", RedirectURIs: []string{testCallback}, Family: "other",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	scope := []string{"mcp", "offline_access"}
	authorization := Authorization{RedirectURI: testCallback, CodeChallenge: testChallenge, Scopes: scope}
	id, err := s.insertPending(ctx, client, authorization, nil, now.Add(time.Minute), now)
	if err != nil {
		t.Fatal(err)
	}
	digest := mcpoauth.DigestToken("retention-code")
	decision, err := s.decidePending(ctx, id, &approval{
		user: "retention-account", family: "other", codeHash: digest, expires: now.Add(time.Minute),
	}, now, nil)
	if err != nil || decision == nil {
		t.Fatalf("approval failed: %v", err)
	}
	first, _ := newPair(s.config, scope, now)
	exchange := func(codeRecord, Grant) *tokenPair { return &first }
	if ok, err := s.exchangeCode(ctx, digest, now, exchange); err != nil || !ok {
		t.Fatalf("exchange failed: %v", err)
	}
	original, err := s.findToken(ctx, "refresh_hash", *first.refreshHash)
	if err != nil || original == nil {
		t.Fatalf("original token missing: %v", err)
	}
	next, _ := newPair(s.config, scope, now)
	if ok, err := s.rotateRefresh(ctx, *original, now, func(Grant) *tokenPair { return &next }); err != nil || !ok {
		t.Fatalf("rotation failed: %v", err)
	}
	later := now.Add(2 * time.Minute)
	if _, err := s.prune(ctx, later); err != nil {
		t.Fatal(err)
	}
	requireSuccessor := func(revoked bool) {
		t.Helper()
		token, err := s.findToken(ctx, "access_hash", next.accessHash)
		if err != nil || token == nil || (token.revokedAt != nil) != revoked {
			t.Fatalf("expected successor with revoked=%t: %v", revoked, err)
		}
	}
	requireSuccessor(false)
	if ok, err := s.exchangeCode(ctx, digest, later, exchange); err != nil || ok {
		t.Fatalf("replayed code accepted=%t: %v", ok, err)
	}
	requireSuccessor(true)
}

func parallelClaims(t *testing.T, count int, claim func() (bool, error)) int {
	t.Helper()
	start := make(chan struct{})
	type outcome struct {
		ok  bool
		err error
	}
	results := make(chan outcome, count)
	for range count {
		go func() {
			<-start
			ok, err := claim()
			results <- outcome{ok, err}
		}()
	}
	close(start)
	succeeded := 0
	for range count {
		result := <-results
		if result.err != nil {
			t.Errorf("concurrent storage operation failed: %v", result.err)
		}
		if result.ok {
			succeeded++
		}
	}
	return succeeded
}

func testExactClients(t *testing.T, h harness) {
	t.Helper()
	s := serviceFrom(h.ctx).store
	ids := make(map[string]string)
	for _, name := range []string{"client", "client ", "Client"} {
		id, err := s.insertDCRClient(h.ctx, ClientMetadata{
			ClientID: name, RedirectURIs: []string{testCallback}, Family: "other",
		}, date.Now(h.ctx))
		if err != nil {
			t.Fatalf("insert %q: %v", name, err)
		}
		ids[name] = id
	}
	for name, id := range ids {
		client, err := s.findClient(h.ctx, name)
		if err != nil || client == nil || client.ID != id {
			t.Fatalf("expected a distinct row for %q: %v", name, err)
		}
	}
}

func testExactAccounts(t *testing.T, h harness) {
	t.Helper()
	f := Testing(h.ctx)
	first, err := f.TokenFor(testUser{"account"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.TokenFor(testUser{"account "})
	if err != nil {
		t.Fatal(err)
	}
	connections, err := Connections(h.ctx, testUser{"account "})
	if err != nil || len(connections) != 1 || connections[0].ID != other.GrantID {
		t.Fatalf("space-suffixed account collided: %+v / %v", connections, err)
	}
	if ok, err := Revoke(h.ctx, first.GrantID, testUser{"account "}); err != nil || ok {
		t.Fatalf("space-suffixed account could revoke another grant: %v / %v", ok, err)
	}
}

func TestSQLiteStoredTextAndMixedTimestamps(t *testing.T) {
	h := openHarness(t, "", func(o *laravel.Options) {
		o.Env = o.Env.With(map[string]string{"DB_READ_URL": "sqlite:" + filepath.Join(t.TempDir(), "empty-replica.sqlite")})
	})
	ctx := h.ctx
	s := serviceFrom(ctx).store
	now := date.Now(ctx).UTC().Truncate(time.Second)
	client, err := s.insertDCRClient(ctx, ClientMetadata{ClientID: "rust-client", Family: "other", RedirectURIs: []string{testCallback}}, now)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := s.createOrReuseGrant(ctx, "account-1", client, "other", []string{"mcp", "offline_access"}, now)
	if err != nil {
		t.Fatal(err)
	}
	pair, issued := newPair(s.config, grant.Scopes, now)
	id, err := s.insertPair(ctx, grant.ID, nil, pair, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.row(tokensTable, id).Update(ctx, db.Values{
		"created_at": now.Format(time.RFC3339), "updated_at": now.Format("2006-01-02 15:04:05.000"),
		"access_expires_at":  now.Add(time.Hour).Format("2006-01-02 15:04:05"),
		"refresh_expires_at": now.AddDate(0, 0, 1).Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	observed, err := s.findToken(ctx, "access_hash", mcpoauth.DigestToken(issued.access.Expose()))
	if err != nil || observed == nil || !sameTime(observed.createdAt, observed.updatedAt) {
		t.Fatalf("mixed stored timestamps failed: %v", err)
	}
	if ok, err := s.touchAccess(ctx, *observed, now); err != nil || !ok {
		t.Fatalf("mixed timestamp access failed: %v %v", ok, err)
	}
	// SQLite accepts invalid UTF-8 bytes when a blob is explicitly cast to text.
	if _, err := db.Exec(ctx, "UPDATE "+s.config.TablePrefix+clientsTable+" SET name = CAST(X'ff' AS TEXT) WHERE id = ?", client); err != nil {
		t.Fatal(err)
	}
	if _, err := s.findClient(ctx, "rust-client"); err == nil {
		t.Fatal("SQLite invalid UTF-8 client text was accepted")
	}
	if _, err := db.Exec(ctx, "UPDATE "+s.config.TablePrefix+grantsTable+" SET user_id = CAST(X'ff' AS TEXT) WHERE id = ?", grant.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := readOne(ctx, s.row(grantsTable, grant.ID), grantProjection); err == nil {
		t.Fatal("SQLite invalid UTF-8 account ID was accepted")
	}
}

func TestSQLiteApplicationOwnedIntegerSchema(t *testing.T) {
	prefix := "shared_"
	h := openHarness(t, "", nil, WithIntegerUserIDs(), WithConfig(func(c *Config) {
		c.TablePrefix, c.Migrations = prefix, false
	}))
	ctx := h.ctx
	installSharedSQLiteSchema(t, ctx)
	const externalAccess = "legacy-access-fixture"
	const externalRefresh = "legacy-refresh-fixture"
	now := date.Now(ctx).UTC()
	created := now.Add(-time.Hour).Format("2006-01-02 15:04:05")
	expires := now.Add(time.Hour).Format(time.RFC3339)
	// Seed using SQL and the cross-language digest encoding rather than the
	// adapter's record writers. The account ID is outside signed 32-bit range.
	for _, insert := range []struct {
		sql      string
		bindings []any
	}{
		{`INSERT INTO shared_oauth_clients
		   (id, client_id, registration, redirect_uris, family, created_at, updated_at)
		   VALUES ('external-client', 'external-public-id', 'dcr', '["https://client.example/callback"]', 'other', ?, ?)`,
			[]any{created, created}},
		{`INSERT INTO shared_grants
		   (id, mcp_oauth_client_id, user_id, scopes, family, created_at, updated_at)
		   VALUES ('external-grant', 'external-client', -2147483649, '["mcp","offline_access"]', 'other', ?, ?)`,
			[]any{created, created}},
		{`INSERT INTO shared_tokens
		   (mcp_grant_id, access_hash, access_expires_at, refresh_hash, refresh_expires_at, created_at, updated_at)
		   VALUES ('external-grant', ?, ?, ?, ?, ?, ?)`,
			[]any{mcpoauth.DigestToken(externalAccess).Hex(), expires, mcpoauth.DigestToken(externalRefresh).Hex(), expires, created, created}},
	} {
		if _, err := db.Exec(ctx, insert.sql, insert.bindings...); err != nil {
			t.Fatal(err)
		}
	}
	h.request(t, "GET", "/via", "", authorizationHeader(externalAccess)).expect(t, 200)
	rotation := h.submit(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"},
		"client_id": {"external-public-id"}, "refresh_token": {externalRefresh}})
	rotation.expect(t, 200)
	h.request(t, "GET", "/mcp", "", authorizationHeader(rotation.json(t)["access_token"].(string))).expect(t, 200)
	h.submit(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"},
		"client_id": {"external-public-id"}, "refresh_token": {externalRefresh}}).expect(t, 400)
	if err := Testing(ctx).AssertRevoked("external-grant"); err != nil {
		t.Fatal(err)
	}
	f := Testing(ctx)
	tokens, err := f.TokenFor(testUser{"-2147483649"})
	if err != nil {
		t.Fatal(err)
	}
	kind, err := db.SelectOne[string](ctx, "SELECT typeof(user_id) FROM "+prefix+grantsTable+" WHERE id = ?", tokens.GrantID)
	if err != nil || kind != "integer" {
		t.Fatalf("account ID storage type was %q: %v", kind, err)
	}
	h.request(t, "GET", "/via", "", authorizationHeader(tokens.Access)).expect(t, 200)
	if _, err := RevokeAll(ctx, testUser{"-2147483649"}); err != nil {
		t.Fatal(err)
	}
	if err := f.AssertRevoked(tokens.GrantID); err != nil {
		t.Fatal(err)
	}
}

// installSharedSQLiteSchema uses the independent application-owned DDL from
// the shared-schema contract, with integer account IDs enabled.
func installSharedSQLiteSchema(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, ddl := range []string{
		`CREATE TABLE shared_oauth_clients (
			id varchar PRIMARY KEY NOT NULL, client_id varchar NOT NULL UNIQUE,
			registration varchar NOT NULL, name varchar, client_uri varchar, logo_uri varchar,
			redirect_uris text NOT NULL, family varchar NOT NULL, metadata_fetched_at datetime,
			last_used_at datetime, created_at datetime, updated_at datetime
		)`,
		`CREATE TABLE shared_grants (
			id varchar PRIMARY KEY NOT NULL,
			mcp_oauth_client_id varchar NOT NULL REFERENCES shared_oauth_clients(id) ON DELETE CASCADE,
			user_id integer NOT NULL, scopes text NOT NULL, family varchar NOT NULL,
			last_used_at datetime, revoked_at datetime, created_at datetime, updated_at datetime
		)`,
		`CREATE TABLE shared_authorization_requests (
			id varchar PRIMARY KEY NOT NULL,
			mcp_oauth_client_id varchar NOT NULL REFERENCES shared_oauth_clients(id) ON DELETE CASCADE,
			redirect_uri text NOT NULL, state text, code_challenge varchar NOT NULL,
			scopes text NOT NULL, resource varchar, expires_at datetime NOT NULL,
			created_at datetime, updated_at datetime
		)`,
		`CREATE TABLE shared_authorization_codes (
			id integer PRIMARY KEY AUTOINCREMENT, code_hash varchar NOT NULL UNIQUE,
			mcp_grant_id varchar NOT NULL REFERENCES shared_grants(id) ON DELETE CASCADE,
			redirect_uri text NOT NULL, code_challenge varchar NOT NULL,
			resource varchar, scopes text NOT NULL, expires_at datetime NOT NULL,
			used_at datetime, created_at datetime, updated_at datetime
		)`,
		`CREATE TABLE shared_tokens (
			id integer PRIMARY KEY AUTOINCREMENT,
			mcp_grant_id varchar NOT NULL REFERENCES shared_grants(id) ON DELETE CASCADE,
			mcp_authorization_code_id integer REFERENCES shared_authorization_codes(id) ON DELETE SET NULL,
			access_hash varchar NOT NULL UNIQUE, access_expires_at datetime NOT NULL,
			refresh_hash varchar UNIQUE, refresh_expires_at datetime, replaced_by_id integer,
			rotated_at datetime, revoked_at datetime, created_at datetime, updated_at datetime
		)`,
	} {
		if _, err := db.Exec(ctx, ddl); err != nil {
			t.Fatal(err)
		}
	}
}

func testRefreshGraceRequiresUsageTimestamps(t *testing.T, h harness) {
	t.Helper()
	ctx := h.ctx
	s := serviceFrom(ctx).store
	fixtures := Testing(ctx)
	for _, column := range []string{"created_at", "updated_at"} {
		t.Run(column, func(t *testing.T) {
			tokens, err := fixtures.TokenFor(testUser{"missing-token-time"})
			if err != nil {
				t.Fatal(err)
			}
			input := refreshInput(tokens.ClientID, tokens.Refresh)
			rotated := h.submit(t, "/oauth/token", input)
			rotated.expect(t, 200)
			access := rotated.json(t)["access_token"].(string)
			succ := s.table(tokensTable).WhereEq("access_hash", mcpoauth.DigestToken(access).Hex())
			if _, err := succ.Update(ctx, db.Values{column: nil}); err != nil {
				t.Fatal(err)
			}
			retry := h.submit(t, "/oauth/token", input)
			retry.expect(t, 400)
			if retry.json(t)["error"] != "invalid_grant" {
				t.Fatal("grace retry was rejected with an unexpected error")
			}
			if err := fixtures.AssertRevoked(tokens.GrantID); err != nil {
				t.Fatal(err)
			}
			h.request(t, "GET", "/mcp", "", authorizationHeader(access)).expect(t, 401)
		})
	}
}
