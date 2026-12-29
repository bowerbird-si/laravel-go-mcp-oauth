package laravelmcpoauth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
)

const (
	testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	testVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	testCallback  = "https://client.example/callback?kept=yes"
)

func (h harness) submit(t *testing.T, path string, fields url.Values) response {
	t.Helper()
	return h.request(t, http.MethodPost, path, fields.Encode(), http.Header{"Content-Type": {formType}})
}

func beginApproval(t *testing.T, h harness, id, callback string) response {
	t.Helper()
	return h.request(t, "GET", "/oauth/authorize?"+approvalQuery(id, callback).Encode(), "", nil)
}

func approvalQuery(id, callback string) url.Values {
	return url.Values{
		"client_id": {id}, "redirect_uri": {callback}, "response_type": {"code"},
		"scope": {"mcp offline_access"}, "state": {" state + café "},
		"code_challenge": {testChallenge}, "code_challenge_method": {"S256"},
	}
}

func csrfField(t *testing.T, body string) string {
	t.Helper()
	_, tail, ok := strings.Cut(body, `name="_token" value="`)
	if !ok {
		t.Fatal("approval form did not contain a CSRF token")
	}
	token, _, _ := strings.Cut(tail, `"`)
	return token
}

func (h harness) registerTestClient(t *testing.T) string {
	t.Helper()
	response := h.request(t, "POST", "/oauth/register",
		fmt.Sprintf(`{"client_name":"Example CLI","redirect_uris":[%q]}`, testCallback),
		http.Header{"Content-Type": {"application/json"}})
	response.expect(t, 201)
	return response.json(t)["client_id"].(string)
}

func exchangeInput(id, code, verifier string) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "client_id": {id}, "code": {code},
		"redirect_uri": {testCallback}, "code_verifier": {verifier},
	}
}

func refreshInput(id, token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {token}}
}

func approveCode(t *testing.T, h harness, id string) string {
	t.Helper()
	started := beginApproval(t, h, id, testCallback)
	started.expect(t, 303)
	pending := started.location(t).Path
	view := h.request(t, "GET", pending, "", nil)
	view.expect(t, 200)
	decision := h.submit(t, pending, url.Values{"decision": {"approve"}, "_token": {csrfField(t, view.body)}})
	decision.expect(t, 303)
	code := decision.location(t).Query().Get("code")
	if code == "" {
		t.Fatal("missing authorization code")
	}
	return code
}

func TestOAuthBrowserFlowAndReplay(t *testing.T) {
	var replayed []RefreshTokenReplayed
	var approved []Grant
	h := openHarness(t, "", func(o *laravel.Options) {
		o.Listeners = []laravel.Listener{laravel.ListenAtDispatch(func(ctx context.Context, e RefreshTokenReplayed) error {
			if db.InTransaction(ctx) {
				t.Error("replay event ran before commit")
			}
			replayed = append(replayed, e)
			return nil
		})}
	}, WithOnGrant(func(ctx context.Context, g Grant) error {
		if db.InTransaction(ctx) {
			t.Error("approval hook ran before commit")
		}
		approved = append(approved, g)
		return nil
	}), WithRegisterURL("/join"), WithUserDisplay(func(*testUser) UserDisplay {
		return UserDisplay{Name: "Jane Van Placeholder"}
	}))

	unknown := beginApproval(t, h, "missing-client", testCallback)
	unknown.expect(t, 401)
	if unknown.headers.Get("Location") != "" {
		t.Fatal("unknown client redirected before trust")
	}

	id := h.registerTestClient(t)
	mismatch := beginApproval(t, h, id, "https://wrong.example/callback")
	mismatch.expect(t, 400)
	if mismatch.headers.Get("Location") != "" {
		t.Fatal("unregistered callback received a redirect")
	}
	started := beginApproval(t, h, id, testCallback)
	started.expect(t, 303)
	pending := started.location(t).Path
	guest := h.request(t, "GET", pending, "", nil)
	guest.expect(t, 200)
	if !strings.Contains(guest.body, pending+"/continue") || !strings.Contains(guest.body, "/join") ||
		guest.headers.Get("Referrer-Policy") != "same-origin" ||
		guest.headers.Get("Content-Security-Policy") != "frame-ancestors 'none'" {
		t.Fatal("guest approval links or headers are missing")
	}
	h.submit(t, pending, url.Values{"decision": {"approve"}}).expect(t, 403)
	login := h.request(t, "GET", pending+"/continue", "", nil)
	login.expect(t, 302)
	if login.location(t).Path != "/login" {
		t.Fatal("guest did not reach login")
	}
	loggedIn := h.request(t, "GET", "/login", "", nil)
	loggedIn.expect(t, 302)
	if loggedIn.location(t).Path != pending+"/continue" {
		t.Fatal("login did not preserve the intended request")
	}
	resumed := h.request(t, "GET", pending+"/continue", "", nil)
	resumed.expect(t, 303)
	if resumed.location(t).Path != pending {
		t.Fatal("continuation did not return to approval")
	}
	page := h.request(t, "GET", pending, "", nil)
	if !strings.Contains(page.body, "Jane Van Placeholder") {
		t.Fatal("signed-in account missing")
	}
	switched := h.submit(t, pending, url.Values{"decision": {"switch"}, "_token": {csrfField(t, page.body)}})
	switched.expect(t, 303)
	if switched.location(t).Path != pending || strings.Contains(h.request(t, "GET", pending, "", nil).body, "Jane Van Placeholder") {
		t.Fatal("switch did not keep pending approval and sign out")
	}
	h.request(t, "GET", "/test/sign-in", "", nil).expect(t, 204)
	approvedPage := h.request(t, "GET", pending, "", nil)
	decision := h.submit(t, pending, url.Values{"decision": {"approve"}, "_token": {csrfField(t, approvedPage.body)}})
	decision.expect(t, 303)
	query := decision.location(t).Query()
	if query.Get("state") != " state + café " || query.Get("kept") != "yes" ||
		query.Get("iss") != h.origin || decision.headers.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("callback bindings or referrer policy missing")
	}

	code := query.Get("code")
	first := h.submit(t, "/oauth/token", exchangeInput(id, code, testVerifier))
	first.expect(t, 200)
	issued := first.json(t)
	bearer := func(v any) http.Header { return http.Header{"Authorization": {"Bearer " + v.(string)}} }
	h.request(t, "GET", "/mcp", "", bearer(issued["access_token"])).expect(t, 200)
	h.submit(t, "/oauth/token", exchangeInput(id, code, testVerifier)).expect(t, 400)
	h.request(t, "GET", "/mcp", "", bearer(issued["access_token"])).expect(t, 401)

	failedProof := approveCode(t, h, id)
	h.submit(t, "/oauth/token", exchangeInput(id, failedProof, strings.Repeat("x", 43))).expect(t, 400)
	h.submit(t, "/oauth/token", exchangeInput(id, failedProof, testVerifier)).expect(t, 400)

	code = approveCode(t, h, id)
	next := h.submit(t, "/oauth/token", exchangeInput(id, code, testVerifier))
	next.expect(t, 200)
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {next.json(t)["refresh_token"].(string)}}
	refresh.Set("scope", "mcp offline_access write")
	wide := h.submit(t, "/oauth/token", refresh)
	wide.expect(t, 400)
	if wide.json(t)["error"] != "invalid_scope" {
		t.Fatal("wide refresh scope not rejected")
	}
	refresh.Del("scope")
	rotation := h.submit(t, "/oauth/token", refresh)
	rotation.expect(t, 200)
	retry := h.submit(t, "/oauth/token", refresh)
	retry.expect(t, 200)
	h.request(t, "GET", "/mcp", "", bearer(rotation.json(t)["access_token"])).expect(t, 401)
	h.request(t, "GET", "/mcp", "", bearer(retry.json(t)["access_token"])).expect(t, 200)
	h.submit(t, "/oauth/token", refresh).expect(t, 400)
	if len(replayed) != 1 || len(approved) != 3 || replayed[0].GrantID != approved[0].ID {
		t.Fatalf("replay/approval event counts: %d / %d", len(replayed), len(approved))
	}
	if err := Testing(h.ctx).AssertRevoked(approved[0].ID); err != nil {
		t.Fatal(err)
	}
	h.request(t, "GET", "/mcp", "", bearer(retry.json(t)["access_token"])).expect(t, 401)
}

func TestApprovalIdentityVerdictsAndCallbackRemoval(t *testing.T) {
	verifiedID := "https://verified.example/oauth/client"
	verifiedCallback := "https://verified.example/callback"
	known := mcpoauth.NewCIMDKnownClient(verifiedID, "Example Verified").WithRedirect(verifiedCallback)
	h := openHarness(t, "", nil, WithKnownClient(known), WithProtectName("Example Protected"))
	for _, test := range []struct {
		name, id, callback, text string
		cimd                     bool
	}{
		{"verified", verifiedID, verifiedCallback, "Connect Example Verified", true},
		{"local", verifiedID, "http://127.0.0.1:1234/app", "program on this computer", true},
		{"other", "client-other", testCallback, "hasn't reviewed it", false},
		{"Example Protected", "client-lookalike", testCallback, "Cancel this request.", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := Testing(h.ctx)
			method := DCR
			if test.cimd {
				method = CIMD
			}
			client, err := f.Client(method, ClientMetadata{
				ClientID: test.id, Name: &test.name, RedirectURIs: []string{test.callback}, Family: "other",
			})
			if err != nil {
				t.Fatal(err)
			}
			id, err := f.Pending(client, Authorization{RedirectURI: test.callback, Scopes: []string{"mcp"}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			path := "/oauth/authorize/" + id
			response := h.request(t, "GET", path, "", nil)
			response.expect(t, 200)
			if !strings.Contains(strings.ReplaceAll(response.body, "&#39;", "'"), test.text) {
				t.Fatalf("approval page lacks verdict text %q", test.text)
			}
			if test.cimd {
				if err := f.service.store.invalidateCIMDClient(h.ctx, test.id, date.Now(h.ctx)); err != nil {
					t.Fatal(err)
				}
				h.request(t, "GET", path, "", nil).expect(t, 400)
			}
		})
	}
}

func TestMachineRevocationLimitsAndMalformedInputs(t *testing.T) {
	h := openHarness(t, "", nil, WithConfig(func(c *Config) {
		c.RegistrationsPerHour = 1
		c.TokensPerMinute = 8
		c.AuthorizationsPerHour = 1
	}))
	id := h.registerTestClient(t)
	f := Testing(h.ctx)
	tokens, err := f.TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	limit := h.request(t, "POST", "/oauth/register", "{}", http.Header{"Content-Type": {"application/json"}})
	limit.expect(t, 429)
	if limit.headers.Get("Retry-After") == "" {
		t.Fatal("rate limit missing Retry-After")
	}
	bad := h.request(t, "POST", "/oauth/token", "client_id=a&client_id=b", http.Header{"Content-Type": {formType}})
	bad.expect(t, 400)
	if bad.json(t)["error"] != "invalid_request" {
		t.Fatal("duplicate form input accepted")
	}
	h.request(t, "POST", "/oauth/token", "scope="+strings.Repeat("x", maxInputBytes), http.Header{"Content-Type": {formType}}).expect(t, 400)
	h.request(t, "GET", "/oauth/authorize?client_id=a&client_id=b", "", nil).expect(t, 400)
	beginApproval(t, h, id, testCallback).expect(t, 429)

	h.submit(t, "/oauth/revoke", url.Values{"token": {tokens.Access}}).expect(t, 400)
	h.submit(t, "/oauth/revoke", url.Values{"client_id": {id}, "token": {tokens.Access}}).expect(t, 200)
	h.request(t, "GET", "/mcp", "", http.Header{"Authorization": {"Bearer " + tokens.Access}}).expect(t, 200)
	h.submit(t, "/oauth/revoke", url.Values{"client_id": {tokens.ClientID}, "token": {tokens.Refresh}}).expect(t, 200)
	if err := f.AssertRevoked(tokens.GrantID); err != nil {
		t.Fatal(err)
	}
	h.request(t, "GET", "/mcp", "", http.Header{"Authorization": {"Bearer " + tokens.Access}}).expect(t, 401)
}

func TestExpiredRefreshDoesNotRevokeGrant(t *testing.T) {
	h := openHarness(t, "", nil)
	f := Testing(h.ctx)
	tokens, err := f.TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	s := f.service.store
	_, err = s.table(tokensTable).WhereEq("refresh_hash", mcpoauth.DigestToken(tokens.Refresh).Hex()).
		Update(h.ctx, db.Values{"refresh_expires_at": date.Now(h.ctx).Add(-time.Minute), "revoked_at": date.Now(h.ctx)})
	if err != nil {
		t.Fatal(err)
	}
	h.submit(t, "/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {tokens.ClientID},
		"refresh_token": {tokens.Refresh}}).expect(t, 400)
	connections, err := Connections(h.ctx, testUser{"account-1"})
	if err != nil || len(connections) != 1 || connections[0].RevokedAt != nil {
		t.Fatalf("expired refresh revoked grant: %v / %v", connections, err)
	}
}

func TestCIMDCallbackIsRecheckedAtDecisionAndExchange(t *testing.T) {
	var invalidate atomic.Bool
	h := openHarness(t, "", nil, WithCanApprove(func(ctx context.Context, _ *testUser) (bool, error) {
		if invalidate.Load() {
			return true, serviceFrom(ctx).store.invalidateCIMDClient(ctx, testDocumentURL, date.Now(ctx))
		}
		return true, nil
	}))
	f := Testing(h.ctx)
	provision := func(id string) {
		t.Helper()
		err := f.FakeMetadata(id, map[string]any{"client_id": id, "redirect_uris": []string{testCallback}})
		if err != nil {
			t.Fatal(err)
		}
	}
	provision(testDocumentURL)
	h.request(t, "GET", "/test/sign-in", "", nil).expect(t, 204)
	start := beginApproval(t, h, testDocumentURL, testCallback)
	start.expect(t, 303)
	pending := start.location(t).Path
	view := h.request(t, "GET", pending, "", nil)
	view.expect(t, 200)
	invalidate.Store(true)
	failed := h.submit(t, pending, url.Values{"decision": {"approve"}, "_token": {csrfField(t, view.body)}})
	failed.expect(t, 400)
	if failed.headers.Get("Location") != "" {
		t.Fatal("decision redirected to a removed callback")
	}
	invalidate.Store(false)

	const second = "https://second-client.example/oauth/metadata.json"
	provision(second)
	code := approveCode(t, h, second)
	if err := f.service.store.invalidateCIMDClient(h.ctx, second, date.Now(h.ctx)); err != nil {
		t.Fatal(err)
	}
	failed = h.submit(t, "/oauth/token", exchangeInput(second, code, testVerifier))
	failed.expect(t, 400)
	if failed.json(t)["error"] != "invalid_grant" {
		t.Fatal("code exchange accepted a removed callback")
	}
}

func TestApprovalRateLimitIsIndependentOfAddressLimits(t *testing.T) {
	h := openHarness(t, "", nil, WithConfig(func(c *Config) { c.ApprovalsPerHour = 1 }))
	id := h.registerTestClient(t)
	h.request(t, "GET", "/test/sign-in", "", nil).expect(t, 204)
	decide := func() response {
		started := beginApproval(t, h, id, testCallback)
		started.expect(t, 303)
		pending := started.location(t).Path
		view := h.request(t, "GET", pending, "", nil)
		view.expect(t, 200)
		return h.submit(t, pending, url.Values{"decision": {"deny"}, "_token": {csrfField(t, view.body)}})
	}
	decide().expect(t, 303)
	over := decide()
	over.expect(t, 429)
	if seconds := over.headers.Get("Retry-After"); seconds == "" || seconds == "0" {
		t.Fatal("approval rate limit did not provide a retry time")
	}
}

func TestConfiguredDiscoveryAndDisabledRegistration(t *testing.T) {
	h := openHarness(t, "", func(o *laravel.Options) {
		o.Configure = func(cfg *config.Config, _ *config.Env) { cfg.App.URL += "/tenant" }
	}, WithConfig(func(c *Config) {
		c.RoutePrefix, c.ResourcePath, c.DynamicRegistration = "/connect", "/stream", false
	}))
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/stream",
		"/.well-known/oauth-protected-resource/tenant/stream"} {
		r := h.request(t, "GET", path, "", nil)
		r.expect(t, 200)
		if r.json(t)["resource"] != h.origin+"/tenant/stream" {
			t.Fatal("configured resource did not appear in protected metadata")
		}
	}
	server := h.request(t, "GET", "/.well-known/oauth-authorization-server", "", nil)
	server.expect(t, 200)
	data := server.json(t)
	if _, ok := data["registration_endpoint"]; ok || data["authorization_endpoint"] != h.origin+"/tenant/connect/authorize" {
		t.Fatal("authorization metadata did not reflect the configured prefix and DCR settings")
	}
	h.request(t, "POST", "/connect/register", "", nil).expect(t, 404)
}

func TestPruneKeepsExpiredCodeUntilItsTokensAreGone(t *testing.T) {
	const codeTTL = 10
	app := laraveltest.New(t, appOptions(t, "https://app.example", "", WithConfig(func(c *Config) {
		c.CodeTTLSeconds = codeTTL
		c.RefreshTokenDays = 1
	})), laraveltest.RefreshDatabase).WithoutRedirects()
	app.FreezeSecond()
	ctx := app.Context()
	s := serviceFrom(ctx).store

	reg := app.PostJSON("/oauth/register", map[string]any{"redirect_uris": []string{testCallback}})
	reg.AssertStatus(201)
	id := reg.JSON[map[string]any]()["client_id"].(string)
	app.Get("/test/sign-in").AssertStatus(204)
	start := app.Get("/oauth/authorize?" + approvalQuery(id, testCallback).Encode()).AssertStatus(303)
	pending := start.Header.Get("Location")
	page := app.Get(pending).AssertStatus(200)
	decision := app.Post(pending, url.Values{"decision": {"approve"}, "_token": {csrfField(t, page.Body)}}).AssertStatus(303)
	callback, err := url.Parse(decision.Header.Get("Location"))
	if err != nil || callback.Query().Get("code") == "" {
		t.Fatalf("approval did not issue a code: %v", err)
	}
	code := callback.Query().Get("code")
	exchange := exchangeInput(id, code, testVerifier)
	first := app.Post("/oauth/token", exchange).AssertStatus(200).JSON[map[string]any]()
	originalAccess := first["access_token"].(string)
	rotated := app.Post("/oauth/token", refreshInput(id, first["refresh_token"].(string))).
		AssertStatus(200).JSON[map[string]any]()
	rotatedAccess := rotated["access_token"].(string)
	independent, err := Testing(ctx).TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	codeRow := s.table(codesTable).WhereEq("code_hash", mcpoauth.DigestToken(code).Hex())
	requireCode := func(want bool) {
		t.Helper()
		if exists, err := codeRow.Exists(ctx); err != nil || exists != want {
			t.Fatalf("code row exists = %v, want %v: %v", exists, want, err)
		}
	}

	app.Travel((codeTTL + 1) * time.Second)
	app.Command("mcp-oauth:prune").AssertExitCode(0)
	requireCode(true)
	app.WithToken(rotatedAccess).Get("/mcp").AssertStatus(200)
	app.Post("/oauth/token", exchange).AssertStatus(400).AssertJSONPath("error", "invalid_grant")
	app.WithToken(originalAccess).Get("/mcp").AssertStatus(401)
	app.WithToken(rotatedAccess).Get("/mcp").AssertStatus(401)
	app.WithToken(independent.Access).Get("/mcp").AssertStatus(200)

	retained, err := readOne(ctx, codeRow, codeProjection)
	if err != nil || retained == nil {
		t.Fatalf("read retained authorization code: %v", err)
	}
	tokens := s.table(tokensTable).WhereEq("mcp_authorization_code_id", retained.id)
	count, err := tokens.Count(ctx)
	if err != nil || count != 2 {
		t.Fatalf("retained code has %d linked tokens, want 2: %v", count, err)
	}
	revoked, err := tokens.WhereNotNull("revoked_at").Count(ctx)
	if err != nil || revoked != 2 {
		t.Fatalf("retained code has %d revoked tokens, want 2: %v", revoked, err)
	}
	app.Travel(32 * 24 * time.Hour)
	app.Command("mcp-oauth:prune").AssertExitCode(0)
	if exists, err := tokens.Exists(ctx); err != nil || exists {
		t.Fatalf("expired tokens survived retention: %v", err)
	}
	requireCode(true)
	app.Command("mcp-oauth:prune").AssertExitCode(0)
	requireCode(false)
}

func TestOversizedCodeVerifierSpendsAndReplaysCodes(t *testing.T) {
	h := openHarness(t, "", nil)
	id := h.registerTestClient(t)
	h.request(t, "GET", "/test/sign-in", "", nil).expect(t, 204)
	tooLong := strings.Repeat("x", 129)
	reject := func(input url.Values) {
		t.Helper()
		res := h.submit(t, "/oauth/token", input)
		res.expect(t, 400)
		if res.json(t)["error"] != "invalid_grant" {
			t.Fatal("expected invalid_grant")
		}
	}

	unused := approveCode(t, h, id)
	reject(exchangeInput(id, unused, tooLong))
	reject(exchangeInput(id, unused, testVerifier))

	used := approveCode(t, h, id)
	first := h.submit(t, "/oauth/token", exchangeInput(id, used, testVerifier))
	first.expect(t, 200)
	issued := first.json(t)
	bearer := authorizationHeader(issued["access_token"].(string))
	h.request(t, "GET", "/mcp", "", bearer).expect(t, 200)
	reject(exchangeInput(id, used, tooLong))
	h.request(t, "GET", "/mcp", "", bearer).expect(t, 401)
	reject(refreshInput(id, issued["refresh_token"].(string)))
}

func TestAuthorizationCodeChecksStoredResourceAndScope(t *testing.T) {
	h := openHarness(t, "", nil)
	id := h.registerTestClient(t)
	h.request(t, "GET", "/test/sign-in", "", nil).expect(t, 204)
	s := serviceFrom(h.ctx).store
	for _, test := range []struct {
		column  string
		bad     any
		problem string
	}{
		{"resource", "https://other.example/mcp", "invalid_target"},
		{"scopes", listJSON([]string{"mcp", "write", "offline_access"}), "invalid_grant"},
	} {
		t.Run(test.column, func(t *testing.T) {
			code := approveCode(t, h, id)
			row := s.table(codesTable).WhereEq("code_hash", mcpoauth.DigestToken(code).Hex())
			if _, err := row.Update(h.ctx, db.Values{test.column: test.bad}); err != nil {
				t.Fatal(err)
			}
			res := h.submit(t, "/oauth/token", exchangeInput(id, code, testVerifier))
			res.expect(t, 400)
			if res.json(t)["error"] != test.problem {
				t.Fatalf("expected %s for stored %s mismatch", test.problem, test.column)
			}
		})
	}
}

func TestOAuthDiscoveryAndEndpointsUnderIssuerPath(t *testing.T) {
	const issuer = "https://app.example/tenant"
	h := openHarness(t, "", func(o *laravel.Options) {
		o.Env = o.Env.With(map[string]string{"APP_URL": issuer})
	})
	resource := h.request(t, "GET", "/.well-known/oauth-protected-resource/tenant/mcp", "", nil)
	resource.expect(t, 200)
	protected := resource.json(t)
	servers := protected["authorization_servers"].([]any)
	if len(servers) != 1 || servers[0] != issuer || protected["resource"] != issuer+"/mcp" {
		t.Fatal("protected resource metadata did not advertise the path-qualified issuer")
	}
	base, err := url.Parse(servers[0].(string))
	if err != nil {
		t.Fatal(err)
	}
	server := h.request(t, "GET", "/.well-known/oauth-authorization-server"+base.EscapedPath(), "", nil)
	server.expect(t, 200)
	data := server.json(t)
	if data["issuer"] != issuer {
		t.Fatal("authorization metadata issuer does not match protected resource metadata")
	}
	endpoint := func(key string) string {
		t.Helper()
		u, err := url.Parse(data[key].(string))
		if err != nil || u.Scheme != base.Scheme || u.Host != base.Host || !strings.HasPrefix(u.Path, "/tenant/oauth/") {
			t.Fatalf("unexpected %s in metadata: %v", key, data[key])
		}
		return u.RequestURI()
	}
	reg := h.request(t, "POST", endpoint("registration_endpoint"),
		fmt.Sprintf(`{"redirect_uris":[%q]}`, testCallback), http.Header{"Content-Type": {"application/json"}})
	reg.expect(t, 201)
	id := reg.json(t)["client_id"].(string)
	query := approvalQuery(id, testCallback)
	query.Set("resource", protected["resource"].(string))
	start := h.request(t, "GET", endpoint("authorization_endpoint")+"?"+query.Encode(), "", nil)
	start.expect(t, 303)
	pending := start.location(t).Path
	if !strings.HasPrefix(pending, "/tenant/oauth/authorize/") {
		t.Fatalf("pending redirect did not retain the issuer path: %q", pending)
	}
	h.request(t, "GET", pending+"/continue", "", nil).expect(t, 302)
	h.request(t, "GET", "/login", "", nil).expect(t, 302)
	continued := h.request(t, "GET", pending+"/continue", "", nil)
	continued.expect(t, 303)
	if continued.location(t).Path != pending {
		t.Fatal("continuation did not return to the prefixed approval route")
	}
	page := h.request(t, "GET", pending, "", nil)
	page.expect(t, 200)
	decision := h.submit(t, pending, url.Values{"decision": {"approve"}, "_token": {csrfField(t, page.body)}})
	decision.expect(t, 303)
	params := decision.location(t).Query()
	if params.Get("iss") != issuer || params.Get("code") == "" {
		t.Fatal("callback missed the path-qualified issuer or code")
	}
	exchange := exchangeInput(id, params.Get("code"), testVerifier)
	exchange.Set("resource", protected["resource"].(string))
	issued := h.submit(t, endpoint("token_endpoint"), exchange)
	issued.expect(t, 200)
	h.submit(t, endpoint("revocation_endpoint"), url.Values{
		"client_id": {id}, "token": {issued.json(t)["access_token"].(string)},
	}).expect(t, 200)
}

func TestDCRLimitsOptionalLinks(t *testing.T) {
	h := openHarness(t, "", nil)
	const prefix = "https://client.example/"
	limit := prefix + strings.Repeat("x", 512-len(prefix))
	for _, pair := range [][2]string{{limit, limit + "x"}, {limit + strings.Repeat("x", 23), limit}} {
		res := h.request(t, "POST", "/oauth/register",
			fmt.Sprintf(`{"redirect_uris":[%q],"client_uri":%q,"logo_uri":%q}`, testCallback, pair[0], pair[1]),
			http.Header{"Content-Type": {"application/json"}})
		res.expect(t, 201)
		data := res.json(t)
		client, err := serviceFrom(h.ctx).store.findClient(h.ctx, data["client_id"].(string))
		if err != nil || client == nil {
			t.Fatalf("load registered client: %v", err)
		}
		for i, field := range []string{"client_uri", "logo_uri"} {
			stored := []*string{client.ClientURI, client.LogoURI}[i]
			value, present := data[field]
			if len(pair[i]) <= 512 && (value != pair[i] || stored == nil || *stored != pair[i]) ||
				len(pair[i]) > 512 && (present || stored != nil) {
				t.Errorf("registration handled %s of %d bytes incorrectly", field, len(pair[i]))
			}
		}
	}
}

func TestExpiredRotatedRefreshDoesNotReplayWithinGrace(t *testing.T) {
	var replays atomic.Int64
	opts := appOptions(t, "https://app.example", "", WithConfig(func(c *Config) {
		c.RefreshGraceSeconds = 120
	}))
	opts.Listeners = []laravel.Listener{laravel.ListenAtDispatch(func(context.Context, RefreshTokenReplayed) error {
		replays.Add(1)
		return nil
	})}
	// Use a real commit so after-commit replay events would reach the listener.
	app := laraveltest.New(t, opts)
	ctx := app.Context()
	migrations, err := laravel.Migrations(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range migrations {
		if err := migration.Run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// Give the original one second of life while keeping its successor's normal TTL.
	app.FreezeSecond()
	fixture, err := Testing(ctx).TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	s := serviceFrom(ctx).store
	row := s.table(tokensTable).WhereEq("refresh_hash", mcpoauth.DigestToken(fixture.Refresh).Hex())
	if _, err := row.Update(ctx, db.Values{"refresh_expires_at": app.Now().Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	input := refreshInput(fixture.ClientID, fixture.Refresh)
	rotated := app.Post("/oauth/token", input).AssertStatus(200).JSON[map[string]any]()
	app.Travel(2 * time.Second)
	app.Post("/oauth/token", input).AssertStatus(400).AssertJSONPath("error", "invalid_grant")
	if replays.Load() != 0 {
		t.Fatal("expired refresh token emitted a replay event")
	}
	app.WithToken(rotated["access_token"].(string)).Get("/mcp").AssertStatus(200)
}

func TestConcurrentRefreshClaimsAndLaterGraceRetry(t *testing.T) {
	// Bound the barrier independently of the context supplied by the query listener.
	deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var reads atomic.Int64
	observed := make(chan struct{})
	h := openHarness(t, "", func(o *laravel.Options) {
		o.QueryListener = func(ctx context.Context, q db.ExecutedQuery) {
			if db.InTransaction(ctx) || !strings.HasPrefix(q.SQL, "select ") ||
				!strings.Contains(q.SQL, `from "mcp_tokens" where "refresh_hash"`) {
				return
			}
			// Pause both HTTP requests as their initial token reads finish.
			if reads.Add(1) == 2 {
				close(observed)
			}
			select {
			case <-observed:
			case <-deadline.Done():
			}
		}
	})
	fixture, err := Testing(h.ctx).TokenFor(testUser{"account-1"})
	if err != nil {
		t.Fatal(err)
	}
	input := refreshInput(fixture.ClientID, fixture.Refresh)
	results := make(chan response, 2)
	for range 2 {
		go func() {
			req := httptest.NewRequestWithContext(deadline, http.MethodPost, h.origin+"/oauth/token", strings.NewReader(input.Encode()))
			req.Header.Set("Content-Type", formType)
			recorder := httptest.NewRecorder()
			h.app.ServeHTTP(recorder, req)
			results <- response{recorder.Code, recorder.Header(), recorder.Body.String()}
		}()
	}
	var winner, loser response
	for range 2 {
		var res response
		select {
		case res = <-results:
		case <-deadline.Done():
			t.Fatalf("refresh requests did not finish after %d initial reads", reads.Load())
		}
		if res.status == 200 {
			winner = res
		} else {
			loser = res
		}
	}
	if reads.Load() != 2 {
		t.Fatalf("observed %d initial refresh reads, want 2", reads.Load())
	}
	winner.expect(t, 200)
	loser.expect(t, 400)
	if loser.json(t)["error"] != "invalid_grant" {
		t.Fatal("concurrent losing claim returned an unexpected error")
	}
	winnerAccess := winner.json(t)["access_token"].(string)
	retry := h.submit(t, "/oauth/token", input)
	retry.expect(t, 200)
	h.request(t, "GET", "/mcp", "", authorizationHeader(winnerAccess)).expect(t, 401)
	h.request(t, "GET", "/mcp", "", authorizationHeader(retry.json(t)["access_token"].(string))).expect(t, 200)
}
