package mcpoauth

import (
	"strings"
	"testing"
)

func TestValidRedirects(t *testing.T) {
	for _, raw := range []string{
		"https://client.example/oauth",
		"HTTPS://CLIENT.EXAMPLE:443/auth_callback?client=one%20two",
		"https://client.example/caf%C3%A9",
		"https://client.example/a..b",
		"https://[2001:db8::1]:8443/oauth",
		"http://127.0.0.1/oauth",
		"http://LOCALHOST:49152/oauth",
		"http://[::1]:65535/oauth",
		"cursor://client/oauth",
		"com.example.client:///oauth",
		"com.example.client:/oauth",
	} {
		if err := ValidateRedirectURI(raw); err != nil || !MatchRedirectURI(raw, raw) {
			t.Errorf("%s failed validation or self-match: %v", raw, err)
		}
	}
}

func TestUnsafeRedirects(t *testing.T) {
	for _, raw := range []string{
		"http://127.0.0.1:1@evil.example/cb", "http://127.0.0.1:@evil.example/",
		"http://127.0.0.1.evil.example/", "http://localhost.evil.example/", "http://localhost./",
		"http://[::1%25lo]/", "http://[::1]evil.example/", "http://127.1/", "http://2130706433/",
		"http://%31%32%37.0.0.1/", "http://127.0.0.1%40evil.example/", "http://[::ffff:127.0.0.1]/",
		"http://localhost:/", "http://localhost:+123/", "http://localhost:port/", "http://localhost:65536/",
		"https://client.example:443:444/", "https://@client.example/", "https://client.example@evil.example/",
		"https:///client.example/", "cursor:////client.example/oauth", "https://client.example\\@evil.example/",
		"javascript:alert(1)", "javascript://client.example/oauth", "DATA://client.example/oauth",
		"file:///etc/hosts", "vbscript://client.example/oauth", "ftp://client.example/oauth",
		"about://client.example/", "blob://client.example/", "ws://client.example/", "wss://client.example/",
		"intent://client.example/", "view-source://client.example/", "https://client.example/oauth#fragment",
		"https://client.example/oauth#", "https://client.example/callback/../x", "https://client.example/callback/./x",
		"https://client.example/callback/.%2E/x", "https://client.example/callback/%2E%2e/x",
		"https://client.example/callback/%2fx", "https://client.example/callback/%5Cx",
		"https://client.example/callback/%0D%0A", "https://client.example/callback/%7f",
		"https://client.example/callback/%G0", "https://client.example/callback/%",
		"https://client.example/callback/é", "https://client.example/callback/ ", "https://client.example/callback/\u007f",
		"https://client.example/callback?param=%0a", "https://2130706433/callback", "https://127.1/callback",
	} {
		if ValidateRedirectURI(raw) == nil || IsLoopbackRedirectURI(raw) || MatchRedirectURI(raw, raw) || DisplayHost(raw) != "" {
			t.Errorf("accepted unsafe redirect %q", raw)
		}
	}
}

func TestRedirectReservedParametersAndLength(t *testing.T) {
	const base = "https://client.example/"
	for _, query := range []string{"code", "a=1&state=2", "%69ss=one", "err%6fr=two", "code=foo;bar"} {
		if err := ValidateRedirectURI(base + "callback?" + query); err != ErrRedirectURIReservedParam {
			t.Errorf("query %q returned %v", query, err)
		}
	}
	if err := ValidateRedirectURI(base + "callback?label=code&office=main"); err != nil {
		t.Fatal(err)
	}
	maximum := base + strings.Repeat("a", 1024-len(base))
	if ValidateRedirectURI(maximum) != nil || ValidateRedirectURI(maximum+"a") != ErrRedirectURITooLong {
		t.Fatal("incorrect redirect byte limit")
	}
}

func TestRedirectMatchingAndDisplay(t *testing.T) {
	for _, host := range []string{"localhost", "127.0.0.1", "[::1]"} {
		registered := "http://" + host + "/auth_callback?app=one"
		requested := "http://" + host + ":49152/auth_callback?app=one"
		if !MatchRedirectURI(registered, requested) || !MatchRedirectURI(requested, registered) ||
			MatchRedirectURI(registered, strings.Replace(requested, "one", "two", 1)) {
			t.Errorf("incorrect loopback match for %s", host)
		}
	}
	for _, pair := range [][2]string{
		{"http://localhost/cb", "http://LOCALHOST:49152/cb"},
		{"http://localhost/cb", "HTTP://localhost:49152/cb"},
		{"http://localhost/cb", "http://localhost:49152/cb?"},
		{"https://client.example/cb", "https://client.example:443/cb"},
		{"https://client.example/cb", "https://client.example/%63b"},
		{"https://client.example/auth_callback", "https://client.example/auth_callbackEVIL"},
	} {
		if MatchRedirectURI(pair[0], pair[1]) {
			t.Errorf("matched distinct callbacks %q", pair)
		}
	}
	for raw, expected := range map[string]string{
		"https://CLIENT.example:443/callback": "client.example",
		"http://[::1]:60000/callback":         "this computer",
		"cursor://CLIENT/callback":            "cursor://client",
		"com.example.client:///callback":      "com.example.client:",
		"com.example.client:/callback":        "com.example.client:",
	} {
		if got := DisplayHost(raw); got != expected {
			t.Errorf("DisplayHost(%q) = %q, want %q", raw, got, expected)
		}
	}
}
