package mcpoauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const (
	documentURL       = "https://client.example/metadata.json"
	callbackURL       = "https://client.example/callback"
	validDocument     = `{"client_id":"https://client.example/metadata.json","redirect_uris":["https://client.example/callback"]}`
	validRegistration = `{"redirect_uris":["https://client.example/callback"]}`
)

func marshalTest(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDocumentURLShape(t *testing.T) {
	for _, raw := range []string{documentURL, "https://client.example:443/a", "https://[::1]:443/a",
		"https://client.example/a/b/..", "https://client.example/a//.."} {
		if !IsDocumentURL(raw) {
			t.Errorf("refused document URL %q", raw)
		}
	}
	for _, raw := range []string{"http://client.example/a", "https://client.example", "https://client.example/",
		"https://client.example/a/..", "https://client.example/a/%2E%2e", "https://client.example/a?", "https://client.example/a#",
		"https://client.example:444/a", "https://client.example:/a", "https://user@client.example/a",
		"https://@client.example/a", "https:///client.example/a", "https:/client.example/a", "https://client.example\\a",
		"https://client.example/a\t", "https://client.example/a\u0085", "https://client.example/" + strings.Repeat("a", 512)} {
		if IsDocumentURL(raw) {
			t.Errorf("accepted invalid document URL %q", raw)
		}
	}
	if _, err := ParseClientDocument("http://client.example/a", []byte(validDocument)); err != ErrInvalidDocumentURL {
		t.Errorf("unexpected invalid URL error: %v", err)
	}
}

func TestParseClientDocument(t *testing.T) {
	data := []byte(`{"client_id":"https://client.example/metadata.json","redirect_uris":["https://client.example/callback"],
		"client_name":" \u200dExample    App ","client_uri":"https://client.example/",
		"logo_uri":"http://client.example/logo","token_endpoint_auth_method":"none"}`)
	got, err := ParseClientDocument(documentURL, data)
	want := ClientDocument{ClientID: documentURL, RedirectURIs: []string{callbackURL},
		ClientName: ptr("Example App"), ClientURI: ptr("https://client.example/")}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseClientDocument = %#v, %v; want %#v", got, err, want)
	}
	for raw, expected := range map[string]error{
		`[]`: ErrInvalidDocumentJSON, `{`: ErrInvalidDocumentJSON, `null`: ErrInvalidDocumentJSON,
		`{}`: ErrClientIDMismatch, `{"client_id":"https://CLIENT.example/metadata.json"}`: ErrClientIDMismatch,
		`{"client_id":["https://client.example/metadata.json"]}`: ErrClientIDMismatch,
		`{"unknown":"\ud800"}`: ErrInvalidDocumentJSON, `{"unknown":"\ud800\u0000"}`: ErrInvalidDocumentJSON,
		`{"unknown":"\udc00"}`: ErrInvalidDocumentJSON, `{"unknown":"\ud83d\ude00"}`: ErrClientIDMismatch,
		"{\"unknown\":\"\xff\"}": ErrInvalidDocumentJSON,
	} {
		if _, err := ParseClientDocument(documentURL, []byte(raw)); err != expected {
			t.Errorf("%q: got %v, want %v", raw, err, expected)
		}
	}
	for _, raw := range []string{`"private_key_jwt"`, `""`, `null`, `[]`, `{}`} {
		data := strings.TrimSuffix(validDocument, "}") + `,"token_endpoint_auth_method":` + raw + "}"
		if _, err := ParseClientDocument(documentURL, []byte(data)); err != ErrUnsupportedAuthMethod {
			t.Errorf("auth method %s: %v", raw, err)
		}
	}
	exact := append([]byte(validDocument), bytes.Repeat([]byte(" "), MaxDocumentBytes-len(validDocument))...)
	if _, err := ParseClientDocument(documentURL, exact); err != nil {
		t.Error(err)
	}
	if _, err := ParseClientDocument(documentURL, append(exact, ' ')); err != ErrDocumentTooLarge {
		t.Errorf("oversized document returned %v", err)
	}
}

func TestDocumentRedirectList(t *testing.T) {
	fields := map[string]any{"client_id": documentURL, "redirect_uris": slices.Repeat([]string{callbackURL}, 20)}
	if got, err := ParseClientDocument(documentURL, marshalTest(t, fields)); err != nil || len(got.RedirectURIs) != 20 {
		t.Fatalf("20 document redirects: %v", err)
	}
	for _, invalid := range []any{nil, []string{}, map[string]string{"0": callbackURL}, []any{callbackURL, 3},
		[]string{callbackURL, callbackURL + "?code=pretend"}, slices.Repeat([]string{callbackURL}, 21)} {
		fields["redirect_uris"] = invalid
		if _, err := ParseClientDocument(documentURL, marshalTest(t, fields)); err != ErrInvalidRedirectURIs {
			t.Errorf("redirects %v returned %v", invalid, err)
		}
	}
}

func TestRegistrationResponse(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{`{"client_name":"  Example\u200d   App  ","redirect_uris":["https://client.example/callback","http://localhost:9000/callback"],
			"grant_types":["authorization_code","refresh_token"],"response_types":["code"],
			"token_endpoint_auth_method":"client_secret_basic","client_secret":"ignored",
			"client_uri":"https://client.example/","logo_uri":"https://client.example/logo","application_type":"native",
			"scope":"mcp","unknown":"ignored"}`,
			`{"application_type":"native","client_id":"client_01","client_id_issued_at":123,"client_name":"Example App","client_uri":"https://client.example/","grant_types":["authorization_code","refresh_token"],"logo_uri":"https://client.example/logo","redirect_uris":["https://client.example/callback","http://localhost:9000/callback"],"response_types":["code"],"scope":"mcp","token_endpoint_auth_method":"none"}`},
		{`{"redirect_uris":["https://client.example/callback"],"token_endpoint_auth_method":{"requested":"anything"},
			"client_uri":"http://client.example/","logo_uri":"https://user@client.example/logo"}`,
			`{"client_id":"client_01","client_id_issued_at":123,"grant_types":["authorization_code"],"redirect_uris":["https://client.example/callback"],"response_types":["code"],"token_endpoint_auth_method":"none"}`},
		{`{"redirect_uris":["https://client.example/callback"],"grant_types":[],"response_types":[],"scope":""}`,
			`{"client_id":"client_01","client_id_issued_at":123,"grant_types":[],"redirect_uris":["https://client.example/callback"],"response_types":[],"scope":"","token_endpoint_auth_method":"none"}`},
	} {
		got, err := ParseRegistration([]byte(tc.input))
		if err != nil {
			t.Fatal(err)
		}
		if result := string(marshalTest(t, got.Response("client_01", 123))); result != tc.want {
			t.Errorf("registration response = %s; want %s", result, tc.want)
		}
	}
}

func TestRegistrationErrors(t *testing.T) {
	check := func(body []byte, sentinel error, code, description string) {
		t.Helper()
		_, err := ParseRegistration(body)
		var dcr *DCRError
		if !errors.Is(err, sentinel) || !errors.As(err, &dcr) || dcr.Code() != code ||
			!strings.Contains(dcr.Description(), description) || dcr.Error() != dcr.Description() {
			t.Errorf("registration %s: %v (%#v)", body, err, dcr)
		}
	}
	for _, raw := range []string{"[", "[]", "null"} {
		check([]byte(raw), ErrInvalidClientMetadata, "invalid_client_metadata", "JSON object")
	}
	for _, tc := range []struct {
		field   string
		invalid any
	}{
		{"grant_types", []string{"client_credentials"}}, {"grant_types", []string{"refresh_token", "implicit"}},
		{"grant_types", map[string]string{"0": "authorization_code"}}, {"response_types", "code"},
		{"response_types", []any{nil}}, {"response_types", []string{"token"}}, {"response_types", nil},
	} {
		body := marshalTest(t, map[string]any{"redirect_uris": []string{callbackURL}, tc.field: tc.invalid})
		check(body, ErrInvalidClientMetadata, "invalid_client_metadata", tc.field)
	}
	check([]byte("{}"), ErrInvalidRedirectURIs, "invalid_redirect_uri", "redirect_uris")
	for _, raw := range []any{nil, []string{}, callbackURL, map[string]string{"0": callbackURL},
		[]any{callbackURL, nil}, []string{"http://client.example/callback"}, slices.Repeat([]string{callbackURL}, 11)} {
		body := marshalTest(t, map[string]any{"redirect_uris": raw})
		check(body, ErrInvalidRedirectURIs, "invalid_redirect_uri", "redirect_uris")
	}
	if _, err := ParseRegistration(marshalTest(t, map[string]any{"redirect_uris": slices.Repeat([]string{callbackURL}, 10)})); err != nil {
		t.Fatal(err)
	}
}

func TestPublishedClientFixtures(t *testing.T) {
	known := BuiltInKnownClients()
	if len(known) != 11 {
		t.Fatalf("got %d built-in clients, want 11", len(known))
	}
	var ids []string
	for _, client := range known {
		if client.ClientID != "" {
			ids = append(ids, client.ClientID)
		}
	}
	for _, name := range []string{"claude", "claude-code", "codex", "cursor", "vscode", "chatgpt", "claude-confidential"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "clients", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var fixture struct {
				ID        string   `json:"client_id"`
				Name      string   `json:"client_name"`
				Redirects []string `json:"redirect_uris"`
			}
			if err := json.Unmarshal(data, &fixture); err != nil {
				t.Fatal(err)
			}

			document, err := ParseClientDocument(fixture.ID, data)
			if name == "chatgpt" || name == "claude-confidential" {
				if err != ErrUnsupportedAuthMethod {
					t.Fatalf("confidential document error = %v", err)
				}
				want := Verdict{Kind: VerdictVerified, Name: fixture.Name, Source: SourceRedirect}
				if got := IdentifyClient("client_01", "", fixture.Redirects[0], known, nil); got != want {
					t.Errorf("callback verdict = %#v; want %#v", got, want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			index := slices.IndexFunc(known, func(c KnownClient) bool { return c.ClientID == fixture.ID })
			if index < 0 {
				t.Fatal("fixture is absent from built-in identities")
			}
			ids = slices.DeleteFunc(ids, func(id string) bool { return id == fixture.ID })
			client := known[index]
			redirects := document.RedirectURIs
			if name == "cursor" {
				// Cursor's document also registers a Grok callback. It is not Cursor identity evidence.
				redirects = slices.DeleteFunc(redirects, func(uri string) bool {
					return uri == "https://grok.com/connectors-oauth-exchange-code/"
				})
			}
			if document.ClientName == nil || *document.ClientName != client.Name || !slices.Equal(redirects, client.RedirectURIs) {
				t.Errorf("metadata and built-in identity disagree: %+v", client)
			}
		})
	}
	if len(ids) != 0 {
		t.Errorf("CIMD identities without a fixture: %q", ids)
	}
}

func TestOptionalMetadataLinkByteLimits(t *testing.T) {
	const prefix = "https://client.example/"
	limit := prefix + strings.Repeat("x", 512-len(prefix))
	for _, overlong := range []string{limit + "x", limit + strings.Repeat("x", 23)} {
		for _, pair := range [][2]string{{limit, overlong}, {overlong, limit}} {
			body := marshalTest(t, map[string]any{
				"client_id": documentURL, "redirect_uris": []string{callbackURL},
				"client_uri": pair[0], "logo_uri": pair[1],
			})
			doc, err := ParseClientDocument(documentURL, body)
			if err != nil {
				t.Fatal(err)
			}
			reg, err := ParseRegistration(body)
			if err != nil {
				t.Fatal(err)
			}
			for i, links := range [][2]*string{{doc.ClientURI, reg.ClientURI}, {doc.LogoURI, reg.LogoURI}} {
				for _, link := range links {
					if len(pair[i]) <= 512 && (link == nil || *link != pair[i]) ||
						len(pair[i]) > 512 && link != nil {
						t.Errorf("optional metadata link of %d bytes was handled incorrectly", len(pair[i]))
					}
				}
			}
		}
	}
}
