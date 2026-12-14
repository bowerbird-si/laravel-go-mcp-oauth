package laravelmcpoauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/date"
	"go.laravel.com/db"
)

func TestConfigValidation(t *testing.T) {
	app := config.App{URL: "https://server.example", Env: config.Production}
	if err := DefaultConfig().Validate(app); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"resource length":   func(c *Config) { c.ResourcePath = "/" + strings.Repeat("x", 512-len(app.URL)) },
		"path":              func(c *Config) { c.ResourcePath = "/a/../mcp" },
		"prefix":            func(c *Config) { c.RoutePrefix = "oauth" },
		"scope":             func(c *Config) { c.Scopes = []string{"invalid scope"} },
		"no scopes":         func(c *Config) { c.Scopes = nil },
		"negative time":     func(c *Config) { c.RefreshGraceSeconds = -1 },
		"zero time":         func(c *Config) { c.MetadataCacheHours = 0 },
		"token prefix":      func(c *Config) { c.TokenPrefix = "mcp:_" },
		"client prefix":     func(c *Config) { c.ClientIDPrefix = "☃" },
		"table prefix":      func(c *Config) { c.TablePrefix = "9_mcp" },
		"identifier length": func(c *Config) { c.TablePrefix = strings.Repeat("a", 64-len(pendingTable)) },
		"header UTF-8":      func(c *Config) { c.UnauthorizedMessage = "invalid\xffvalue" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultConfig()
			change(&cfg)
			if cfg.Validate(app) == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
	atLimit := DefaultConfig()
	atLimit.ResourcePath = "/" + strings.Repeat("x", 511-len(app.URL))
	if err := atLimit.Validate(app); err != nil {
		t.Fatalf("512-byte resource URL was rejected: %v", err)
	}
	for _, raw := range []string{"http://server.example", "//server.example", "https://account@server.example", "https://server.example?#"} {
		bad := app
		bad.URL = raw
		if DefaultConfig().Validate(bad) == nil {
			t.Fatalf("invalid application URL accepted: %s", raw)
		}
	}

	opts := appOptions(t, "http://server.example", "")
	opts.Env = opts.Env.With(map[string]string{"MCP_OAUTH_SCOPES": "mcp   read", "MCP_OAUTH_ACCESS_TTL": "5", "MCP_OAUTH_DCR": "false"})
	instance, err := laravel.New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	settings := serviceFrom(instance.Context(t.Context())).store.config
	if settings.DynamicRegistration || settings.AccessTokenTTLSeconds != 5 || strings.Join(settings.Scopes, " ") != "mcp read" {
		t.Fatalf("environment overrides not applied: %+v", settings)
	}
	opts.Env = opts.Env.With(map[string]string{"MCP_OAUTH_CODE_TTL": "oops"})
	if _, err := laravel.Migrations(opts); err == nil {
		t.Fatal("malformed environment variable was accepted")
	}
}

func TestRegistrationIsPerAppAndRejectsUnsafeOptions(t *testing.T) {
	pkg := New[testUser]()
	first := appOptions(t, "http://first.example", "")
	second := appOptions(t, "http://second.example", "")
	first.Packages, second.Packages = []laravel.Package{pkg}, []laravel.Package{pkg}
	first.Env = first.Env.With(map[string]string{"MCP_OAUTH_TABLE_PREFIX": "first_"})
	second.Env = second.Env.With(map[string]string{"MCP_OAUTH_TABLE_PREFIX": "second_"})
	for i, opts := range []laravel.Options{first, second} {
		migrations, err := laravel.Migrations(opts)
		if err != nil || len(migrations) != 5 {
			t.Fatalf("collected migrations: %d / %v", len(migrations), err)
		}
		app, err := laravel.New(opts)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close()
		s := serviceFrom(app.Context(t.Context()))
		if s.store.config.TablePrefix != []string{"first_", "second_"}[i] || s.urls.Issuer != []string{"http://first.example", "http://second.example"}[i] {
			t.Fatal("package state crossed applications")
		}
		if _, ok := s.registry.documents.(*mcpoauth.FakeDocuments); !ok {
			t.Fatal("testing did not install fake documents")
		}
	}
	invalid := appOptions(t, "https://server.example", "", WithDocuments(mcpoauth.NewFakeDocuments()))
	invalid.Env = invalid.Env.With(map[string]string{"APP_ENV": "production"})
	if _, err := laravel.Migrations(invalid); err == nil {
		t.Fatal("production accepted a fake fetcher")
	}
	if _, err := laravel.Migrations(appOptions(t, "http://server.example", "", WithIntegerUserIDs())); err == nil {
		t.Fatal("integer accounts accepted bundled string migrations")
	}
}

func TestViewsAndFixtureHelpers(t *testing.T) {
	h := openHarness(t, "", func(o *laravel.Options) {
		o.Views = fstest.MapFS{
			"vendor/mcp-oauth/approve.html": &fstest.MapFile{Data: []byte("Override {{.App.Host}} {{.ServiceName}}")},
		}
	})
	f := Testing(h.ctx)
	const id = "https://client.example/oauth/metadata"
	const callback = "https://client.example/callback"
	if err := f.FakeMetadata(id, map[string]any{"client_id": id, "redirect_uris": []string{callback}}); err != nil {
		t.Fatal(err)
	}
	hit, err := f.service.registry.Resolve(h.ctx, id)
	if err != nil || hit == nil {
		t.Fatalf("fake registration was not resolved: %v", err)
	}
	pending, err := f.Pending(hit, Authorization{RedirectURI: callback, Scopes: []string{"mcp"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := h.request(t, "GET", "/oauth/authorize/"+pending, "", nil)
	res.expect(t, 200)
	if res.body != "Override client.example Example Server" || res.headers.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("approval override or headers missing: %q", res.body)
	}
	bad := h.request(t, "GET", "/oauth/authorize/bad", "", nil)
	bad.expect(t, 400)
	if !strings.Contains(bad.body, "This connection request has expired") {
		t.Fatal("problem view did not render the message")
	}
	tokens, err := f.TokenFor(&testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"%v", "%#v", "%+v"} {
		str := fmt.Sprintf(format, tokens)
		if strings.Contains(str, tokens.Access) || strings.Contains(str, tokens.Refresh) {
			t.Fatal("fixture formatting leaked credentials")
		}
	}
}

func TestConnectionsRevocationEventsAndCommands(t *testing.T) {
	var created []GrantCreated
	var revoked []GrantRevoked
	h := openHarness(t, "", func(o *laravel.Options) {
		o.Listeners = []laravel.Listener{
			laravel.ListenAtDispatch(func(ctx context.Context, e GrantCreated) error {
				if db.InTransaction(ctx) {
					t.Error("created event dispatched inside transaction")
				}
				created = append(created, e)
				return nil
			}),
			laravel.ListenAtDispatch(func(ctx context.Context, e GrantRevoked) error {
				if db.InTransaction(ctx) {
					t.Error("revoked event dispatched inside transaction")
				}
				revoked = append(revoked, e)
				return nil
			}),
		}
	})
	ctx := h.ctx
	f := Testing(ctx)
	user := testUser{"account-1"}
	rollback := errors.New("roll back fixture")
	if err := db.Transaction(ctx, func(ctx context.Context) error {
		if _, err := Testing(ctx).TokenFor(user); err != nil {
			return err
		}
		if len(created) != 0 {
			t.Error("event dispatched before outer commit")
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if len(created) != 0 {
		t.Fatal("rolled-back transaction dispatched a creation event")
	}
	first, err := f.TokenFor(user)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.TokenFor(user)
	if err != nil {
		t.Fatal(err)
	}
	connections, err := Connections(ctx, user)
	if err != nil || len(connections) != 2 || len(created) != 2 {
		t.Fatalf("connections or creation events missing: %d, %d, %v", len(connections), len(created), err)
	}
	if ok, err := Revoke(ctx, first.GrantID, testUser{"account-1 "}); err != nil || ok {
		t.Fatalf("different account revoked the grant: %v %v", ok, err)
	}
	if ok, err := Revoke(ctx, first.GrantID, user); err != nil || !ok {
		t.Fatalf("could not revoke grant: %v %v", ok, err)
	}
	if count, err := RevokeAll(ctx, user); err != nil || count != 1 {
		t.Fatalf("could not revoke remaining grant: %v %v", count, err)
	}
	if err := f.AssertRevoked(second.GrantID); err != nil {
		t.Fatal(err)
	}
	if len(revoked) != 2 || revoked[0].Reason != ReasonUser || revoked[1].Reason != ReasonApplication {
		t.Fatalf("wrong revocation events: %v", revoked)
	}

	s := f.service.store
	if _, err := s.table(clientsTable).WhereEq("client_id", first.ClientID).
		Update(ctx, db.Values{"name": "Example\x1b[31m\nCLI"}); err != nil {
		t.Fatal(err)
	}
	output := command(t, h, "mcp-oauth:clients")
	if strings.Contains(output, "\x1b") || !strings.Contains(output, "Example[31mCLI") || !strings.Contains(output, "Grants") {
		t.Fatalf("invalid clients command table: %q", output)
	}
	if !strings.Contains(command(t, h, "schedule:list"), "mcp-oauth:prune") {
		t.Fatal("daily prune schedule not installed")
	}
	if _, err := s.row(grantsTable, first.GrantID).Update(ctx, db.Values{"revoked_at": date.Now(ctx).AddDate(0, 0, -100)}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(command(t, h, "mcp-oauth:prune"), "1 grants") ||
		len(revoked) != 3 || revoked[2].Reason != ReasonPrune {
		t.Fatalf("prune did not remove retained grant: %v", revoked)
	}
	if !cleanSchedule(t) {
		t.Fatal("pruning remains scheduled after opt-out")
	}
}

func command(t *testing.T, h harness, name string) string {
	t.Helper()
	var output, stderr bytes.Buffer
	c := console.New(strings.NewReader(""), &output, &stderr)
	if err := h.app.Call(t.Context(), c, name); err != nil {
		t.Fatalf("%s: %v (%s)", name, err, stderr.String())
	}
	return output.String()
}

func cleanSchedule(t *testing.T) bool {
	t.Helper()
	h := openHarness(t, "", nil, WithConfig(func(c *Config) { c.SchedulePrune = false }))
	return !strings.Contains(command(t, h, "schedule:list"), "mcp-oauth:prune")
}

func TestPruneKeepsAClientWithSurvivingPendingOrGrant(t *testing.T) {
	h := openHarness(t, "", nil)
	s := serviceFrom(h.ctx).store
	now := date.Now(h.ctx)
	old := now.AddDate(0, 0, -31)
	callback := "https://client.example/callback"
	for i, keep := range []string{"pending", "grant", ""} {
		clientID, err := s.insertDCRClient(h.ctx, ClientMetadata{
			ClientID: fmt.Sprintf("client-%d", i), Family: "other", RedirectURIs: []string{callback},
		}, old)
		if err != nil {
			t.Fatal(err)
		}
		switch keep {
		case "pending":
			_, err = s.insertPending(h.ctx, clientID, Authorization{RedirectURI: callback}, nil, now.Add(time.Hour), now)
		case "grant":
			_, err = s.createOrReuseGrant(h.ctx, "account-1", clientID, "other", []string{"mcp"}, old)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	counts, err := s.prune(h.ctx, now)
	if err != nil || counts.clients != 1 {
		t.Fatalf("client cleanup: %+v / %v", counts, err)
	}
}
