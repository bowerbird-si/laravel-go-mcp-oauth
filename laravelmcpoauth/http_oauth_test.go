package laravelmcpoauth

import (
	"context"
	"fmt"
	"net/http"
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
	query := url.Values{
		"client_id": {id}, "redirect_uri": {callback}, "response_type": {"code"},
		"scope": {"mcp offline_access"}, "state": {" state + café "},
		"code_challenge": {testChallenge}, "code_challenge_method": {"S256"},
	}
	return h.request(t, "GET", "/oauth/authorize?"+query.Encode(), "", nil)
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
