package mcpoauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func FuzzPKCEAndSecret(f *testing.F) {
	f.Add(rfcVerifier, rfcChallenge, "sample_", "sample_rt_fixture")
	f.Add(strings.Repeat("~", 128), strings.Repeat("_", 43), "", "fixture-._~+/==")
	f.Add(strings.Repeat("A", 43), "", "mcp_", "sample=internal=")
	f.Add(strings.Repeat("A", 129), "wrong", "mcp_", strings.Repeat("a", MaxTokenLen+1))
	f.Add("", "", "", "====")
	f.Add("a\x00", "\xff", "", "foo bar")
	f.Fuzz(func(t *testing.T, verifier, challenge, prefix, token string) {
		if VerifyPKCE(verifier, challenge) && (!ValidCodeVerifier(verifier) || !ValidCodeChallenge(challenge)) {
			t.Fatal("invalid PKCE input verified")
		}
		if ValidCodeVerifier(verifier) {
			hash := sha256.Sum256([]byte(verifier))
			expected := base64.RawURLEncoding.EncodeToString(hash[:])
			if !VerifyPKCE(verifier, expected) || VerifyPKCE(verifier, challenge) != (expected == challenge) {
				t.Fatal("incorrect PKCE verification")
			}
		}
		if FitsToken(token) != (len(token) >= 1 && len(token) <= MaxTokenLen) {
			t.Fatal("incorrect token size check")
		}
		if kind, ok := TokenKindOf(prefix, token); ok && (!FitsToken(token) ||
			!strings.HasPrefix(token, prefix+string(kind)) || len(token) <= len(prefix)+3) {
			t.Fatal("classified a credential without a matching prefix and payload")
		}
		valid := FitsToken(token)
		seenPayload, seenPadding := false, false
		for _, r := range token {
			isTokenChar := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~+/", r)
			switch {
			case !seenPadding && isTokenChar:
				seenPayload = true
			case r == '=' && seenPayload:
				seenPadding = true
			default:
				valid = false
			}
		}
		if got, ok := ParsePersonalAccessAuthorization("bEaReR " + token); ok != valid || ok && got.Expose() != token {
			t.Fatal("bearer syntax mismatch")
		}
	})
}

func FuzzRedirectURI(f *testing.F) {
	for _, pair := range [][2]string{
		{"http://127.0.0.1/callback", "http://127.0.0.1:49152/callback"},
		{"http://localhost/cb", "http://LOCALHOST:49152/cb"},
		{"http://[::1]:65535/cb?", "http://[::1]/cb"},
		{"https://client.example/cb", "https://client.example:443/cb"},
		{"https://client.example/cb/%2e.", "https://client.example/cb/%2e."},
		{"https://client.example/cb?%63ode=a", "https://@client.example/cb"},
		{"com.example.app:///cb", "com.example.app:/cb"},
		{"https://client.example/%2F", "https://client.example/%5c"},
		{"", "\x00"},
	} {
		f.Add(pair[0], pair[1])
	}
	f.Fuzz(func(t *testing.T, registered, requested string) {
		matched := MatchRedirectURI(registered, requested)
		if matched != MatchRedirectURI(requested, registered) ||
			matched && (ValidateRedirectURI(registered) != nil || ValidateRedirectURI(requested) != nil) {
			t.Fatal("matching requires two valid redirects and is symmetric")
		}
		if matched && registered != requested && (!IsLoopbackRedirectURI(registered) || !IsLoopbackRedirectURI(requested)) {
			t.Fatal("distinct non-loopback redirects matched")
		}
		for _, uri := range []string{registered, requested} {
			valid := ValidateRedirectURI(uri) == nil
			if valid != MatchRedirectURI(uri, uri) || valid != (DisplayHost(uri) != "") ||
				!valid && IsLoopbackRedirectURI(uri) {
				t.Fatal("redirect validation disagrees with matching or display")
			}
		}
	})
}

func FuzzCIMDDocument(f *testing.F) {
	f.Add(documentURL, []byte(validDocument))
	f.Add(documentURL, []byte(`{"client_id":"https://client.example/metadata.json","redirect_uris":["cursor://test/callback"],"client_name":"  Example\u200d App","client_uri":"https://client.example"}`))
	f.Add(documentURL, []byte(`{"client_id":"https://client.example/metadata.json","token_endpoint_auth_method":null}`))
	f.Add(documentURL, []byte(`{"client_id":"https://CLIENT.example/metadata.json","redirect_uris":[]}`))
	f.Add("https://client.example:444/metadata.json", []byte(validDocument))
	f.Add(documentURL+"#", []byte(validDocument))
	f.Add(documentURL, []byte("[]"))
	f.Add(documentURL, append([]byte(validDocument), []byte(strings.Repeat(" ", MaxDocumentBytes))...))
	f.Fuzz(func(t *testing.T, rawURL string, body []byte) {
		doc, err := ParseClientDocument(rawURL, body)
		if err != nil {
			return
		}
		if len(body) > MaxDocumentBytes || doc.ClientID != rawURL || !IsDocumentURL(rawURL) {
			t.Fatal("document ID or size policy bypassed")
		}
		checkDocumentRedirects(t, doc.RedirectURIs, 20)
		checkDocumentName(t, doc.ClientName)
		for _, link := range []*string{doc.ClientURI, doc.LogoURI} {
			if link != nil && !strings.HasPrefix(strings.ToLower(*link), "https://") {
				t.Fatal("non-HTTPS link")
			}
		}
	})
}

func FuzzDCRRegistration(f *testing.F) {
	for _, body := range []string{
		validRegistration, "{}", "[]", `{"redirect_uris":["https://client.example/callback?err%6fr=x"]}`,
		`{"redirect_uris":["http://127.0.0.1:9000/cb"],"grant_types":["authorization_code","refresh_token"]}`,
		`{"redirect_uris":["https://client.example/callback"],"token_endpoint_auth_method":{"ignored":true},"response_types":[]}`,
		`{"redirect_uris":["https://client.example/callback"],"grant_types":[null]}`,
	} {
		f.Add([]byte(body))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		reg, err := ParseRegistration(body)
		if err != nil {
			return
		}
		checkDocumentRedirects(t, reg.RedirectURIs, 10)
		checkDocumentName(t, reg.ClientName)
		if reg.Response("client_01", 42)["token_endpoint_auth_method"] != "none" {
			t.Fatal("registration advertised confidential authentication")
		}
		for _, grant := range reg.GrantTypes {
			if grant != "authorization_code" && grant != "refresh_token" {
				t.Fatal("unexpected grant type")
			}
		}
		for _, response := range reg.ResponseTypes {
			if response != "code" {
				t.Fatal("unexpected response type")
			}
		}
	})
}

func checkDocumentRedirects(t *testing.T, redirects []string, limit int) {
	t.Helper()
	if len(redirects) < 1 || len(redirects) > limit {
		t.Fatal("callback count out of bounds")
	}
	for _, callback := range redirects {
		if ValidateRedirectURI(callback) != nil {
			t.Fatal("accepted invalid callback")
		}
	}
}

func checkDocumentName(t *testing.T, name *string) {
	t.Helper()
	if name != nil && (*name == "" || CleanName(*name) != *name || strings.IndexFunc(*name, unicode.IsControl) >= 0) {
		t.Fatal("invalid cleaned name")
	}
}

func FuzzScope(f *testing.F) {
	f.Add("read offline_access read Read write", "read write", "read write")
	f.Add("! #[ ]~ mcp:write", "read write", "mcp:write")
	f.Add("read  write", "read write", "read write")
	f.Add("read\twrite", "read write", "")
	f.Add("unknown", "offline_access write read", "")
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, input, settings, previous string) {
		configured, approved := strings.Fields(settings), strings.Fields(previous)
		parsed, err := ParseScopes(input)
		if err == nil {
			roundTrip, err := ParseScopes(JoinScopes(parsed))
			if err != nil || !slices.Equal(parsed, roundTrip) || len(parsed) != len(scopeSet(parsed)) ||
				!slices.Equal(parsed, firstOccurrences(strings.Split(input, " "))) {
				t.Fatal("scope list did not round-trip retaining first occurrences")
			}
		}
		for _, request := range []*string{nil, &input} {
			chosen := GrantedScopes(request, configured)
			for _, scope := range chosen {
				if !slices.Contains(configured, scope) &&
					!(scope == OfflineAccess && (request == nil || input == "" || slices.Contains(parsed, scope))) {
					t.Fatalf("unexpected grant %q", scope)
				}
			}
			narrowed, err := NarrowScopes(request, approved)
			if request == nil && (err != nil || !slices.Equal(narrowed, approved)) {
				t.Fatal("omitted scope changed the grant")
			}
			if request != nil && err == nil {
				if !slices.Equal(narrowed, parsed) {
					t.Fatal("narrowing changed requested scopes")
				}
				for _, scope := range narrowed {
					if !slices.Contains(approved, scope) {
						t.Fatal("narrowing added an unapproved scope")
					}
				}
			}
		}
	})
}

func firstOccurrences(tokens []string) []string {
	var result []string
	for i, token := range tokens {
		if !slices.Contains(tokens[:i], token) {
			result = append(result, token)
		}
	}
	return result
}

func FuzzResource(f *testing.F) {
	const resource = "https://app.example/mcp"
	for _, pair := range [][2]string{
		{resource, "HTTPS://APP.EXAMPLE:443/mcp///"}, {resource, resource + "#"}, {resource, resource + "?"},
		{resource, "https://app.example:8443/mcp"}, {resource + "?a=a", resource + "?a=%61"},
		{"http://localhost:80/mcp", "http://LOCALHOST/mcp/"}, {"", resource}, {"cursor://client/callback", resource},
	} {
		f.Add(pair[0], pair[1])
	}
	f.Fuzz(func(t *testing.T, sent, configured string) {
		result := CheckResource(&sent, configured)
		if CheckResource(nil, configured) != nil || result != CheckResource(&configured, sent) {
			t.Fatal("resource omission or symmetry failed")
		}
		if result == nil {
			for _, raw := range []string{sent, configured} {
				if CheckResource(&raw, raw) != nil || CheckResource(ptr(raw+"#"), raw) == nil {
					t.Fatal("self-match or fragment policy failed")
				}
			}
		}
	})
}

func FuzzNames(f *testing.F) {
	for _, name := range []string{"Сlaude Code Helper", "C-l-a-u-d-e", "ＯpenＡI Internal", "Clauden",
		"\u200dOpen AI\u202e Helper", "СΗΑΤ-GΡΤ", strings.Repeat("界", 121), "ᄀ-ᅡ", "e\u0301", ""} {
		f.Add(name, "Claude\nClaude Code\nOpenAI\nChatGPT\n")
	}
	f.Fuzz(func(t *testing.T, name, protectedText string) {
		clean := CleanName(name)
		if utf8.RuneCountInString(clean) > 120 || strings.TrimSpace(clean) != clean || CleanName(clean) != clean ||
			strings.IndexFunc(clean, func(r rune) bool { return unicode.IsControl(r) || isNameFormat(r) }) >= 0 {
			t.Fatal("cleaning invariant failed")
		}
		folded := FoldName(name)
		if strings.IndexFunc(folded, func(r rune) bool { return !nameAlphanumeric(r) }) >= 0 {
			t.Fatal("folded name contains a separator")
		}
		protected := strings.Split(protectedText, "\n")
		match := LookalikeOf(name, protected)
		if match != "" {
			want := FoldName(match)
			if !slices.Contains(protected, match) || want == "" || !strings.Contains(folded, want) {
				t.Fatal("returned name was not a protected match")
			}
			for _, option := range protected {
				if utf8.RuneCountInString(FoldName(option)) > utf8.RuneCountInString(want) &&
					LookalikeOf(name, []string{option}) != "" {
					t.Fatal("returned match was not the longest")
				}
			}
		}
	})
}

func FuzzGuestMessage(f *testing.F) {
	f.Add("POST", "application/json", true, []byte(guestExample), "server/discover")
	f.Add("POST", "APPLICATION/JSON ; charset=utf-8", true, []byte(guestExample), "server/discover,initialize")
	f.Add("GET", "application/json", true, []byte(guestExample), "server/discover")
	f.Add("POST", "application/json", false, []byte(guestExample), "server/discover")
	f.Add("POST", "application/json", true, []byte("["+guestExample+"]"), "server/discover")
	f.Add("POST", "application/json", true, []byte(guestExample+"{}"), "server/discover")
	f.Add("POST", "application/json", true, []byte(`{"jsonrpc":"2.0","method":"x","method":"server/discover"}`), "server/discover")
	f.Add("POST", "application/json", true, []byte(`{"jsonrpc":"2.0","method":"server/discover","Method":"tools/call"}`), "server/discover")
	f.Add("POST", "application/json", true, []byte(`{"jsonrpc":"2.0","method":"server/discover","params":[],"id":1}`), "server/discover")
	f.Add("POST", "application/json", true, []byte("{\"jsonrpc\":\"2.0\",\"method\":\"server/discover\",\"bad\":\"\xff\"}"), "server/discover")
	f.Fuzz(func(t *testing.T, method, contentType string, hasType bool, body []byte, allowed string) {
		methods := strings.Split(allowed, ",")
		if !IsGuestMessage(method, contentType, hasType, body, methods) {
			return
		}
		mediaType, _, _ := strings.Cut(contentType, ";")
		if method != "POST" || !hasType || strings.ToLower(strings.TrimSpace(mediaType)) != "application/json" ||
			!utf8.Valid(body) || firstJSONByte(body) != '{' {
			t.Fatal("guest transport policy bypass")
		}
		var decoded struct {
			JSONRPC string `json:"jsonrpc"`
			Method  string `json:"method"`
		}
		if err := json.Unmarshal(body, &decoded); err != nil ||
			decoded.JSONRPC != "2.0" || !slices.Contains(methods, decoded.Method) {
			t.Fatal("struct decoding disagrees with guest authorization")
		}
		var fields map[string]json.RawMessage
		var version, called *string
		if json.Unmarshal(body, &fields) != nil || json.Unmarshal(fields["jsonrpc"], &version) != nil ||
			json.Unmarshal(fields["method"], &called) != nil || version == nil || *version != "2.0" ||
			called == nil || !slices.Contains(methods, *called) {
			t.Fatal("accepted a non-guest JSON-RPC call")
		}
	})
}

func FuzzChallengeQuote(f *testing.F) {
	for _, value := range []string{metadataURL, `a "quote" and C:\path`, "é", "bad\r\nnext", "bad\u0085", "\x00", "", "\xff"} {
		f.Add(value, "invalid_token", "Expired.", "mcp offline_access")
	}
	f.Fuzz(func(t *testing.T, value, code, description, scopes string) {
		check := func(header string, err error) {
			t.Helper()
			if err == nil && strings.IndexFunc(header, unicode.IsControl) >= 0 {
				t.Fatal("raw control in challenge")
			}
		}
		quoted, err := QuoteChallengeValue(value)
		if err == nil {
			check(quoted, nil)
			unquoted, err := strconv.Unquote(quoted)
			if err != nil || unquoted != value {
				t.Fatal("quoted challenge value did not round-trip")
			}
		} else if utf8.ValidString(value) && strings.IndexFunc(value, unicode.IsControl) < 0 {
			t.Fatal("clean challenge value was refused")
		}
		offered := strings.Split(scopes, " ")
		check(UnauthorizedChallenge(value, offered, nil))
		check(UnauthorizedChallenge(value, offered, &BearerError{code, description}))
		check(InsufficientScopeChallenge(value, offered))
	})
}

func FuzzFetchURL(f *testing.F) {
	for _, raw := range []string{documentURL, "HTTPS://client.example.:443/metadata", "https://8.8.8.8/metadata",
		"https://[2606:4700:4700::1111]/metadata", "https://[::ffff:127.0.0.1]/metadata",
		"https://[64:ff9b::a00:1]/metadata", "https://desk.local./metadata", "https://@client.example/metadata",
		"https://client.example:8443/metadata", "https://client.example/../", "https://127.1/metadata"} {
		f.Add(raw, []byte{127, 0, 0, 1})
	}
	f.Add(documentURL, make([]byte, 16))
	f.Add(documentURL, []byte{8, 8, 8, 8})
	f.Fuzz(func(t *testing.T, raw string, address []byte) {
		checkURL := func(raw string) {
			if IsFetchableURL(raw) {
				u, err := url.Parse(raw)
				if err != nil || u.Scheme != "https" || !httpsDefaultPort(u) || u.User != nil || isLocalDNSName(u.Hostname()) {
					t.Fatal("fetch URL policy bypassed")
				}
				if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !IsPublicIP(ip) {
					t.Fatal("non-public literal accepted")
				}
			}
			if IsDocumentURL(raw) {
				u, err := url.Parse(raw)
				if err != nil || u.Scheme != "https" || !httpsDefaultPort(u) || !nonRootPath(u.EscapedPath()) ||
					strings.ContainsAny(raw, "?#") {
					t.Fatal("document URL policy bypassed")
				}
			}
		}
		checkURL(raw)
		for _, size := range []int{4, 16} {
			if len(address) < size {
				continue
			}
			ip, _ := netip.AddrFromSlice(address[:size])
			unmapped := ip.Unmap()
			const metadata = "/metadata"
			host := ip.String()
			if ip.Is6() {
				host = "[" + host + "]"
			}
			if (unmapped.IsPrivate() || unmapped.IsLoopback() || unmapped.IsLinkLocalUnicast() ||
				unmapped.IsMulticast() || unmapped.IsUnspecified()) && IsPublicIP(ip) {
				t.Fatal("classifier accepted a non-public IP")
			}
			checkURL("https://" + host + metadata)
		}
	})
}
