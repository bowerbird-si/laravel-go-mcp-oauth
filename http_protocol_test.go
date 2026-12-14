package mcpoauth

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const metadataURL = "https://app.example/.well-known/oauth-protected-resource/mcp"

func TestBearerChallenges(t *testing.T) {
	header, err := UnauthorizedChallenge(metadataURL, []string{"mcp", OfflineAccess, "mcp"}, nil)
	want := fmt.Sprintf(`Bearer resource_metadata="%s", scope="mcp offline_access"`, metadataURL)
	if err != nil || header != want {
		t.Errorf("401 header = %q, %v; want %q", header, err, want)
	}
	header, err = UnauthorizedChallenge(metadataURL, []string{"mcp"}, &BearerError{"invalid_token", `The "access token" expired at C:\clock.`})
	want += `, error="invalid_token", error_description="The \"access token\" expired at C:\\clock."`
	if err != nil || header != want {
		t.Errorf("401 error header = %q, %v; want %q", header, err, want)
	}
	header, err = InsufficientScopeChallenge(metadataURL, []string{"mcp:write", "mcp:admin"})
	want = fmt.Sprintf(`Bearer error="insufficient_scope", scope="mcp:write mcp:admin", resource_metadata="%s"`, metadataURL)
	if err != nil || header != want {
		t.Errorf("403 header = %q, %v; want %q", header, err, want)
	}
	description := `The "access token" expired.`
	if got := ErrorBody("invalid_token", description); !reflect.DeepEqual(got, map[string]string{
		"error": "invalid_token", "error_description": description,
	}) {
		t.Errorf("OAuth error body = %q", got)
	}
}

func TestChallengeRejectsControls(t *testing.T) {
	for _, bad := range []string{"bad\r\nheader", "bad\t", "bad\x00", "bad\x7f", "bad\u0085"} {
		check := func(header string, err error) {
			t.Helper()
			if header != "" || err != ErrChallengeControlChar {
				t.Errorf("control %q returned header %q and error %v", bad, header, err)
			}
		}
		check(QuoteChallengeValue(bad))
		check(UnauthorizedChallenge(bad, nil, nil))
		check(UnauthorizedChallenge(metadataURL, []string{bad}, nil))
		check(UnauthorizedChallenge(metadataURL, nil, &BearerError{bad, "expired"}))
		check(UnauthorizedChallenge(metadataURL, nil, &BearerError{"invalid_token", bad}))
		check(InsufficientScopeChallenge(bad, nil))
		check(InsufficientScopeChallenge(metadataURL, []string{bad}))
	}
}

func TestDiscoveryURLs(t *testing.T) {
	const issuer = "https://app.example:8443/tenant"
	got := NewURLs(issuer+"/", "/api/mcp/", "/auth/v2/")
	want := URLs{
		Issuer: issuer, Resource: issuer + "/api/mcp/",
		ResourceMetadata: "https://app.example:8443/.well-known/oauth-protected-resource/tenant/api/mcp/",
		Authorize:        issuer + "/auth/v2/authorize", Token: issuer + "/auth/v2/token",
		Register: issuer + "/auth/v2/register", Revoke: issuer + "/auth/v2/revoke",
	}
	if got != want {
		t.Errorf("NewURLs = %#v; want %#v", got, want)
	}
	got = NewURLs("https://[::1]:8443/", "/", "/")
	if got.Resource != "https://[::1]:8443/" ||
		got.ResourceMetadata != "https://[::1]:8443/.well-known/oauth-protected-resource" ||
		got.Authorize != "https://[::1]:8443/authorize" {
		t.Errorf("root resource URLs = %#v", got)
	}
}

func TestDiscoveryMetadata(t *testing.T) {
	urls := NewURLs("https://app.example", "mcp", "oauth")
	resource := ProtectedResourceMetadata(urls, []string{"mcp", OfflineAccess, "mcp:write", OfflineAccess})
	const wantResource = `{"resource":"https://app.example/mcp","authorization_servers":["https://app.example"],"scopes_supported":["mcp","mcp:write","offline_access"],"bearer_methods_supported":["header"]}`
	if got := string(marshalTest(t, resource)); got != wantResource {
		t.Errorf("protected resource JSON = %s; want %s", got, wantResource)
	}
	const wantAuth = `{"issuer":"https://app.example","authorization_endpoint":"https://app.example/oauth/authorize","token_endpoint":"https://app.example/oauth/token","registration_endpoint":"https://app.example/oauth/register","revocation_endpoint":"https://app.example/oauth/revoke","response_types_supported":["code"],"grant_types_supported":["authorization_code","refresh_token"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none"],"client_id_metadata_document_supported":true,"authorization_response_iss_parameter_supported":true,"scopes_supported":["mcp","offline_access"]}`
	got := string(marshalTest(t, AuthorizationServerMetadata(urls, []string{"mcp"}, true, true)))
	if got != wantAuth {
		t.Errorf("authorization server JSON = %s; want %s", got, wantAuth)
	}
	wantDisabled := strings.Replace(wantAuth, `"registration_endpoint":"https://app.example/oauth/register",`, "", 1)
	wantDisabled = strings.Replace(wantDisabled, `"client_id_metadata_document_supported":true`, `"client_id_metadata_document_supported":false`, 1)
	got = string(marshalTest(t, AuthorizationServerMetadata(urls, []string{"mcp"}, false, false)))
	if got != wantDisabled {
		t.Errorf("disabled authorization server JSON = %s; want %s", got, wantDisabled)
	}
}

const guestExample = `{"jsonrpc":"2.0","method":"server/discover","id":1}`

func TestGuestMessage(t *testing.T) {
	methods := []string{"server/discover"}
	if !IsGuestMessage("POST", "Application/JSON ; charset=utf-8", true, []byte(guestExample), methods) ||
		!IsGuestMessage("POST", "application/json", true, []byte(" \n\t"+guestExample+" \r\n"), methods) {
		t.Fatal("listed method in a JSON POST was refused")
	}
	for _, tc := range []struct {
		verb, mediaType string
		hasType         bool
		methods         []string
	}{
		{"GET", "application/json", true, methods}, {"post", "application/json", true, methods},
		{"POST", "application/json", false, methods}, {"POST", "application/jsonx", true, methods},
		{"POST", "application/jſon", true, methods},
		{"POST", "application/json", true, nil}, {"POST", "application/json", true, []string{"other"}},
	} {
		if IsGuestMessage(tc.verb, tc.mediaType, tc.hasType, []byte(guestExample), tc.methods) {
			t.Errorf("accepted guest request %#v", tc)
		}
	}
	for _, fields := range []string{
		`"params": {}, "id": null`, `"params": [], "id": -1.5e9`,
		`"id": "\uD83D\uDE00"`, `"extra":1,"Extra":2`,
	} {
		body := `{"jsonrpc":"2.0","method":"server/discover",` + fields + "}"
		if !IsGuestMessage("POST", "application/json", true, []byte(body), methods) {
			t.Errorf("refused valid guest envelope %q", body)
		}
	}
	for _, fields := range []string{
		`"Method":"tools/call"`, `"JsonRPC":"1.0"`, `"Params":{}`, `"paramſ":[]`, `"ID":null`,
		`"extra":1,"extr\u0061":2`, `"params":{},"params":[]`, `"id":1,"id":2`,
		`"params":null`, `"params":true`, `"params":"text"`, `"params":1`,
		`"id":true`, `"id":false`, `"id":{}`, `"id":[]`, `"id":"\uD800"`, `"id":"\uDC00"`,
	} {
		body := `{"jsonrpc":"2.0","method":"server/discover",` + fields + "}"
		if IsGuestMessage("POST", "application/json", true, []byte(body), methods) {
			t.Errorf("accepted invalid guest envelope %q", body)
		}
	}
	for _, body := range []string{"[" + guestExample + "]", `["2.0","server/discover"]`, guestExample + "{}", guestExample + "\x00",
		`{"jsonrpc":"1.0","method":"server/discover"}`, `{"JSONRPC":"2.0","method":"server/discover"}`,
		`{"jsonrpc":"2.0","method":"server/discover","method":"server/discover"}`, `{"jsonrpc":"2.0","method":null}`,
		`{"jsonrpc":"2.0","method":"server/discover","jsonrpc":"1.0"}`, "null", "",
		"{\"jsonrpc\":\"2.0\",\"method\":\"server/discover\",\"pa\":{\"uuuuu\x9a\":[1,2]}}",
	} {
		if IsGuestMessage("POST", "application/json", true, []byte(body), methods) {
			t.Errorf("accepted invalid guest body %q", body)
		}
	}
}
