package laravelmcpoauth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	laravel "go.laravel.com"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/web"
)

func authorizationHeader(value string) http.Header {
	return http.Header{"Authorization": {"Bearer " + value}, "Accept": {"application/json"}}
}

func TestMCPGuardOriginsGuestsScopesAndUse(t *testing.T) {
	var suspended atomic.Bool
	h := openHarness(t, "", nil, WithConfig(func(c *Config) { c.Scopes = []string{"mcp", "write"} }),
		WithCanUse(func(_ context.Context, _ *testUser) (bool, error) { return !suspended.Load(), nil }))
	preflight := h.request(t, "OPTIONS", "/mcp", "", http.Header{"Origin": {"https://client.example"}})
	preflight.expect(t, 204)
	if preflight.headers.Get("Allow") != "GET, POST, DELETE, OPTIONS" ||
		preflight.headers.Get("Access-Control-Allow-Origin") != "https://client.example" ||
		preflight.headers.Get("Vary") != "Origin" ||
		preflight.headers.Get("Access-Control-Max-Age") != "600" {
		t.Fatalf("unexpected preflight headers: %v", preflight.headers)
	}
	h.request(t, "OPTIONS", "/mcp", "", http.Header{"Origin": {"https://other.example"}}).expect(t, 204)
	disallowed := h.request(t, "GET", "/mcp", "", http.Header{"Origin": {"https://other.example"}})
	disallowed.expect(t, 403)
	if disallowed.json(t)["error"] != "invalid_origin" || disallowed.headers.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("foreign origin received access")
	}
	h.request(t, "GET", "/mcp", "", http.Header{"Origin": {h.origin, h.origin}}).expect(t, 403)
	raw := " { \"jsonrpc\": \"2.0\", \"method\": \"server/discover\", \"params\": { \"space\": \" x \" } } \n"
	guest := h.request(t, "POST", "/mcp", raw, http.Header{"Content-Type": {"application/json; charset=utf-8"}})
	guest.expect(t, 200)
	if guest.body != raw {
		t.Fatal("guest request body changed")
	}
	for name, test := range map[string]struct {
		method, body string
		contentTypes []string
	}{
		"batch":          {"POST", "[" + raw + "]", []string{"application/json"}},
		"get":            {"GET", raw, []string{"application/json"}},
		"wrong MIME":     {"POST", raw, []string{"text/plain"}},
		"duplicate MIME": {"POST", raw, []string{"application/json", "application/json"}},
		"invalid UTF-8":  {"POST", strings.Replace(raw, " x ", "\xff", 1), []string{"application/json"}},
		"other method":   {"POST", strings.Replace(raw, "server/discover", "tools/call", 1), []string{"application/json"}},
	} {
		t.Run(name, func(t *testing.T) {
			h.request(t, test.method, "/mcp", test.body, http.Header{"Content-Type": test.contentTypes}).expect(t, 401)
		})
	}
	challenge := h.request(t, "GET", "/mcp", "", http.Header{"Origin": {h.origin}})
	challenge.expect(t, 401)
	if challenge.json(t)["error"] != "unauthorized" || strings.Contains(challenge.headers.Get("WWW-Authenticate"), "write") {
		t.Fatal("missing-token challenge advertised more than the default scope")
	}
	invalid := h.request(t, "GET", "/mcp", "", authorizationHeader("bogus"))
	invalid.expect(t, 401)
	if permit := invalid.headers.Get("WWW-Authenticate"); !strings.Contains(permit, `error="invalid_token"`) {
		t.Fatal("invalid bearer challenge missing error")
	}

	f := Testing(h.ctx)
	tokens, err := f.TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	s := f.service.store
	before, err := s.findToken(h.ctx, "access_hash", mcpoauth.DigestToken(tokens.Access))
	if err != nil || before == nil || !sameTime(before.updatedAt, before.createdAt) {
		t.Fatalf("unexpected initial token timestamp: %v", err)
	}
	header := authorizationHeader(tokens.Access)
	allowed := h.request(t, "POST", "/mcp", "{}", header)
	allowed.expect(t, 200)
	grant := allowed.json(t)
	if grant["id"] != tokens.GrantID || grant["client"] != tokens.ClientID || grant["user"] != "account-1" || grant["pat"] != false {
		t.Fatal("OAuth grant or authenticated context was not attached")
	}
	used, err := s.findToken(h.ctx, "access_hash", mcpoauth.DigestToken(tokens.Access))
	if err != nil || used == nil || used.updatedAt.Sub(*used.createdAt) < time.Second {
		t.Fatalf("first use did not advance timestamp: %v", err)
	}
	h.request(t, "GET", "/via", "", header).expect(t, 200)
	rechecked, err := s.findToken(h.ctx, "access_hash", mcpoauth.DigestToken(tokens.Access))
	if err != nil || rechecked == nil || !sameTime(rechecked.updatedAt, used.updatedAt) {
		t.Fatalf("access timestamp was not throttled: %v", err)
	}
	suspended.Store(true)
	h.request(t, "GET", "/mcp", "", header).expect(t, 401)
	h.request(t, "GET", "/via", "", header).expect(t, 401)
	suspended.Store(false)
	if _, err := s.row(grantsTable, tokens.GrantID).Update(h.ctx, db.Values{"scopes": `["write"]`}); err != nil {
		t.Fatal(err)
	}
	denied := h.request(t, "GET", "/mcp", "", header)
	denied.expect(t, 403)
	if header := denied.headers.Get("WWW-Authenticate"); !strings.Contains(header, `error="insufficient_scope", scope="mcp"`) {
		t.Fatal("missing-scope challenge did not advertise the missing scope")
	}
}

func TestPersonalAccessTokenValidationAndStorageIsolation(t *testing.T) {
	for _, prefix := range []string{"", "mcp", "mcp_at_", "mcp_", "☃", "bad."} {
		options := appOptions(t, "http://server.example", "", WithPersonalAccessTokens(prefix, patResolver))
		if _, err := laravel.Migrations(options); err == nil {
			t.Fatalf("accepted invalid or overlapping prefix %q", prefix)
		}
	}
	var calls atomic.Int64
	var suspended atomic.Bool
	h := openHarness(t, "", nil, WithPersonalAccessTokens("pat_", func(ctx context.Context, secret mcpoauth.Secret) (*PersonalAccessToken[testUser], error) {
		calls.Add(1)
		return patResolver(ctx, secret)
	}), WithCanUse(func(_ context.Context, _ *testUser) (bool, error) {
		return !suspended.Load(), nil
	}))

	// Construct raw requests without net/http canonicalizing field whitespace.
	for _, raw := range []string{
		"Bearer  pat_good", "Bearer pat_good ", "Bearer\tpat_good", "Basic pat_good",
		"Bearer pat_good,pat_other", "Bearer pat_?bad", "Bearer pat_=bad",
		"Bearer pat_" + strings.Repeat("x", mcpoauth.MaxTokenLen), "Bearer pat_\r\n",
	} {
		r := httptest.NewRequest("GET", "/mcp", nil).WithContext(h.ctx)
		r.Header.Set("Authorization", raw)
		request := web.NewRequest(r).WithContext(h.ctx)
		handler := Authenticate[testUser]()
		if res := handler.Handle(request, func(*web.Request) *web.Response { return web.NoContent() }); res.Status != 401 {
			t.Fatalf("malformed PAT header produced %d", res.Status)
		}
		if user, err := Tokens[testUser]()(request); user != nil || err != nil {
			t.Fatal("malformed PAT accepted by Tokens")
		}
	}
	duplicate := http.Header{"Authorization": {"Bearer pat_good", "Bearer pat_good"}}
	h.request(t, "GET", "/mcp", "", duplicate).expect(t, 401)
	if calls.Load() != 0 {
		t.Fatal("malformed PAT reached resolver")
	}

	tokens, err := Testing(h.ctx).TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	s := serviceFrom(h.ctx).store
	legacy := "legacy-access-value"
	if _, err := s.table(tokensTable).WhereEq("access_hash", mcpoauth.DigestToken(tokens.Access).Hex()).
		Update(h.ctx, db.Values{"access_hash": mcpoauth.DigestToken(legacy).Hex()}); err != nil {
		t.Fatal(err)
	}
	h.request(t, "GET", "/mcp", "", authorizationHeader(legacy)).expect(t, 200)
	if err := db.From(h.ctx).Schema().Drop(h.ctx, s.config.TablePrefix+tokensTable); err != nil {
		t.Fatal(err)
	}

	good := h.request(t, "GET", "/mcp", "", http.Header{"Authorization": {"bEaReR pat_good"}})
	good.expect(t, 200)
	grant := good.json(t)
	if grant["id"] != "record-42" || grant["client"] != "" || grant["pat"] != true ||
		strings.Contains(grant["debug"].(string), "record-42") || len(grant["scopes"].([]any)) != 1 {
		t.Fatal("PAT grant fields or redaction incorrect")
	}
	h.request(t, "GET", "/via", "", authorizationHeader("pat_good")).expect(t, 200)
	h.request(t, "GET", "/mcp", "", authorizationHeader("pat_miss")).expect(t, 401)
	h.request(t, "GET", "/via", "", authorizationHeader("pat_miss")).expect(t, 401)
	h.request(t, "GET", "/mcp", "", authorizationHeader("pat_noscope")).expect(t, 403)
	h.request(t, "GET", "/via", "", authorizationHeader("pat_noscope")).expect(t, 200)
	for _, token := range []string{"pat_error", "pat_id", "pat_blank", "pat_badscope", legacy} {
		for _, path := range []string{"/mcp", "/via"} {
			failure := h.request(t, "GET", path, "", authorizationHeader(token))
			failure.expect(t, 503)
			if failure.headers.Get("Retry-After") != "5" || failure.headers.Get("Cache-Control") != "no-store" ||
				failure.headers.Get("WWW-Authenticate") != "" || strings.Contains(failure.body, token) {
				t.Fatal("unavailable credential response exposed details or incorrect headers")
			}
		}
	}
	suspended.Store(true)
	h.request(t, "GET", "/mcp", "", authorizationHeader("pat_good")).expect(t, 401)
	h.request(t, "GET", "/via", "", authorizationHeader("pat_good")).expect(t, 401)
}

func patResolver(_ context.Context, secret mcpoauth.Secret) (*PersonalAccessToken[testUser], error) {
	pat := &PersonalAccessToken[testUser]{ID: "record-42", User: &testUser{"account-1"}, Scopes: []string{"mcp", "mcp"}}
	switch secret.Expose() {
	case "pat_good":
	case "pat_noscope":
		pat.Scopes = nil
	case "pat_id":
		pat.ID = secret.Expose()
	case "pat_blank":
		pat.ID = " "
	case "pat_badscope":
		pat.Scopes = []string{"invalid scope"}
	case "pat_error":
		return nil, errors.New(secret.Expose())
	default:
		return nil, nil
	}
	return pat, nil
}

func TestAccessUsageCanAdvanceAfterFiveMinutes(t *testing.T) {
	h := openHarness(t, "", nil)
	f := Testing(h.ctx)
	tokens, err := f.TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	s := f.service.store
	now := date.Now(h.ctx)
	token, err := s.findToken(h.ctx, "access_hash", mcpoauth.DigestToken(tokens.Access))
	if err != nil || token == nil {
		t.Fatalf("test token missing: %v", err)
	}
	if ok, err := s.touchAccess(h.ctx, *token, now); err != nil || !ok {
		t.Fatalf("first use: %v / %v", ok, err)
	}
	if ok, err := s.touchAccess(h.ctx, *token, now.Add(6*time.Minute)); err != nil || !ok {
		t.Fatalf("later use: %v / %v", ok, err)
	}
	grant, err := readOne(h.ctx, s.row(grantsTable, tokens.GrantID), grantProjection)
	if err != nil || grant == nil || grant.LastUsedAt == nil || grant.LastUsedAt.Sub(now) < 5*time.Minute {
		t.Fatalf("usage was not updated after throttle interval: %v", err)
	}
}
