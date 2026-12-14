package mcpoauth

import (
	"slices"
	"testing"
)

func ptr(value string) *string { return &value }

func TestParseScopes(t *testing.T) {
	for input, want := range map[string][]string{
		"read offline_access read Read write offline_access": {"read", "offline_access", "Read", "write"},
		"! #[ ]~ mcp:write": {"!", "#[", "]~", "mcp:write"},
	} {
		got, err := ParseScopes(input)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("ParseScopes(%q) = %q, %v; want %q", input, got, err, want)
		}
	}
	for _, input := range []string{"", " ", "read  write", " read", "read ", "read\twrite", "read\nwrite",
		"read\rwrite", "read\x00", "read\x7f", "é", "r\"ead", "r\\ead"} {
		if _, err := ParseScopes(input); err != ErrInvalidScopeSyntax {
			t.Errorf("ParseScopes(%q) returned %v", input, err)
		}
	}
}

func TestGrantedAndNarrowScopes(t *testing.T) {
	configured := []string{"read", "write"}
	for _, input := range []string{"unknown", "Read", "write bad\tlist"} {
		if got := GrantedScopes(&input, configured); !slices.Equal(got, []string{"read"}) {
			t.Errorf("fallback for %q = %q", input, got)
		}
	}
	for _, request := range []*string{nil, ptr("")} {
		if !slices.Equal(GrantedScopes(request, configured), []string{"read", OfflineAccess}) ||
			!slices.Equal(GrantedScopes(request, []string{OfflineAccess}), []string{OfflineAccess}) {
			t.Fatal("incorrect default scopes")
		}
	}
	if !slices.Equal(GrantedScopes(ptr("unknown"), []string{OfflineAccess, "read"}), []string{"read"}) ||
		!slices.Equal(GrantedScopes(ptr("unknown write offline_access write read"), configured), []string{"write", OfflineAccess, "read"}) {
		t.Fatal("incorrect requested scope selection")
	}
	for _, cfg := range [][]string{configured, nil} {
		if !slices.Equal(GrantedScopes(ptr(OfflineAccess), cfg), []string{OfflineAccess}) {
			t.Fatal("explicit offline access request denied")
		}
	}
	if !SameScopeSet(configured, []string{"write", "write", "read"}) || SameScopeSet(configured, []string{"Read", "write"}) {
		t.Fatal("scope set comparison mismatch")
	}
	got, err := NarrowScopes(nil, configured)
	if err != nil || !slices.Equal(got, configured) {
		t.Fatal("omitted refresh scope did not preserve the grant")
	}
	for input, want := range map[string][]string{"write write": {"write"}, "write read": {"write", "read"}} {
		got, err := NarrowScopes(&input, configured)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("NarrowScopes(%q) = %q, %v", input, got, err)
		}
	}
	for input, want := range map[string]error{"read offline_access": ErrScopeNotGranted, "Read": ErrScopeNotGranted,
		"": ErrInvalidScopeSyntax, "read\twrite": ErrInvalidScopeSyntax} {
		if _, err := NarrowScopes(&input, configured); err != want {
			t.Errorf("NarrowScopes(%q) returned %v, want %v", input, err, want)
		}
	}
}

func TestResourceIndicators(t *testing.T) {
	const resource = "https://app.example/mcp"
	if CheckResource(nil, resource) != nil {
		t.Fatal("omitted resource was refused")
	}
	for _, pair := range [][2]string{
		{resource, resource}, {"HTTPS://APP.example:443/mcp///", resource},
		{resource, "https://app.example:443/mcp/"}, {"http://LOCALHOST:80/mcp", "http://localhost/mcp/"},
		{"https://app.example/", "https://app.example"},
		{"https://APP.example/mcp/?tenant=abc", "https://app.example/mcp?tenant=abc"},
		{"https://app.example:8443/mcp/?tenant=abc", "https://app.example:8443/mcp?tenant=abc"},
	} {
		if err := CheckResource(&pair[0], pair[1]); err != nil {
			t.Errorf("%q did not match %q: %v", pair[0], pair[1], err)
		}
	}
	for _, input := range []string{
		"", "/mcp", "https://app.example", "https://app.example/mcp#fragment", "https://app.example/mcp#",
		"https://app.example/tenant/../mcp", "https://app.example/%6dcp", "https://app.example/MCP",
		"https://app.example/mcp?tenant=abc", "https://app.example/mcp?", "https://app.example:8443/mcp",
		"https://app.example:/mcp", "https://app.example:/mcp/", "http://app.example/mcp",
		"https://other.example/mcp", "https://app.example.evil.example/mcp", "https://app.example@other.example/mcp",
		" https://app.example/mcp", "https://app.example/mcp\t",
	} {
		if err := CheckResource(&input, resource); err != ErrInvalidResource {
			t.Errorf("unexpected result for %q: %v", input, err)
		}
	}
	if CheckResource(ptr(resource), resource+"#") != ErrInvalidResource {
		t.Fatal("configured resource with fragment was accepted")
	}
	for _, input := range []string{
		"https://app.example:8443/mcp?tenant=abc/", "https://app.example:8443/mcp?tenant=ABC",
		"https://app.example:8443/mcp?tenant=%61bc", "https://app.example:08443/mcp?tenant=abc",
		"https://app.example/mcp?tenant=abc",
	} {
		if CheckResource(&input, "https://app.example:8443/mcp?tenant=abc") != ErrInvalidResource {
			t.Errorf("incorrect match with %q", input)
		}
	}
}
