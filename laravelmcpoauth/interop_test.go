package laravelmcpoauth

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRustInterop exercises both adapters against one disposable SQLite file.
// Build the optional peer in testdata/interop and point MCP_OAUTH_RUST_PEER at it.
func TestRustInterop(t *testing.T) {
	peer := os.Getenv("MCP_OAUTH_RUST_PEER")
	if peer == "" {
		t.Skip("set MCP_OAUTH_RUST_PEER to the compiled Rust test peer")
	}
	path := filepath.Join(t.TempDir(), "shared.sqlite")
	h := openHarness(t, "sqlite:"+path, nil)
	account := testUser{"fixture"}
	rust := func(action string, pair TestingTokens) TestingTokens {
		t.Helper()
		input, err := json.Marshal(pair)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), peer, path, action)
		cmd.Stdin = bytes.NewReader(input)
		output, err := cmd.Output()
		if err != nil {
			t.Fatalf("Rust %s: %v", action, err)
		}
		var result TestingTokens
		if err := json.Unmarshal(output, &result); err != nil {
			t.Fatalf("Rust %s response: %v", action, err)
		}
		return result
	}

	// Go issues, Rust validates and rotates, Go revokes, Rust observes.
	first, err := Testing(h.ctx).TokenFor(account)
	if err != nil {
		t.Fatal(err)
	}
	next := rust("rotate", first)
	h.request(t, "GET", "/via", "", authorizationHeader(next.Access)).expect(t, 200)
	if ok, err := Revoke(h.ctx, first.GrantID, account); err != nil || !ok {
		t.Fatalf("Go revoke: %v", err)
	}
	rust("revoked", next)

	// Rust issues, Go validates and rotates, Rust revokes, Go observes.
	first = rust("issue", TestingTokens{})
	h.request(t, "GET", "/via", "", authorizationHeader(first.Access)).expect(t, 200)
	rotation := h.submit(t, "/oauth/token", url.Values{
		"grant_type": {"refresh_token"}, "client_id": {first.ClientID}, "refresh_token": {first.Refresh},
	})
	rotation.expect(t, 200)
	next = TestingTokens{Access: rotation.json(t)["access_token"].(string), GrantID: first.GrantID}
	rust("revoke", next)
	h.request(t, "GET", "/mcp", "", authorizationHeader(next.Access)).expect(t, 401)
}
