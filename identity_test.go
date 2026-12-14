package mcpoauth

import (
	"strings"
	"testing"
)

func TestCleanName(t *testing.T) {
	for name, expected := range map[string]string{
		" \n\tPro\u200dject\u202e\x00\u008f\u202f  Hub ": "Project Hub",
		"\u00ad\ufeff \U0001bca1\U000e0020":              "",
		strings.Repeat("界", 121):                         strings.Repeat("界", 120),
		strings.Repeat("界", 119) + " X":                  strings.Repeat("界", 119),
	} {
		if got := CleanName(name); got != expected {
			t.Errorf("CleanName(%q) = %q, want %q", name, got, expected)
		}
	}
}

func TestLookalikeNames(t *testing.T) {
	protected := []string{"Claude", "Claude Code", "ChatGPT", "OpenAI", "Cursor", "Codex", "Example Brand", "", " … "}
	for name, expected := range map[string]string{
		"Сlaude": "Claude", "Cӏaude": "Claude", "Ｃｌａｕｄｅ": "Claude", "C\u200dlaude": "Claude",
		"Claude Helper": "Claude", "Claude.Code—Helper": "Claude Code", "ChatGPT": "ChatGPT", "СΗΑΤ-GΡΤ": "ChatGPT",
		"CIaude": "Claude", "C1aude": "Claude", "0penAI": "OpenAI", "openai": "OpenAI", "Claude": "Claude",
		"Cıaude": "Claude", "Cl aude": "Claude", "Clau de": "Claude", "C-l-a-u-d-e": "Claude",
		"Open AI": "OpenAI", "Open AI Helper": "OpenAI", "Chat GPT Plus": "ChatGPT", "ChatGPT Plus": "ChatGPT",
		"A Helper for Example—Brand": "Example Brand",
	} {
		if got := LookalikeOf(name, protected); got != expected {
			t.Errorf("LookalikeOf(%q) = %q, want %q", name, got, expected)
		}
	}
	for _, name := range []string{"C1oud", "C1aud", "0penAPI", "Open Tools 10", "Open Album", "Clauden",
		"Chatter", "Cursory Notes", "Codexa", "Open Helpful AI", "Examples Branding", "Cloud Utility", "Claud",
		"Chat Bridge", "東京", "—"} {
		if got := LookalikeOf(name, protected); got != "" {
			t.Errorf("%q is a false match for %q", name, got)
		}
	}
}

func TestKnownClientEvidence(t *testing.T) {
	known := BuiltInKnownClients()
	const (
		dcr       = "client_01"
		codex     = "https://chatgpt.com/oauth/codex/client.json"
		claude    = "https://claude.ai/api/mcp/auth_callback"
		unrelated = "https://client.example/callback"
	)
	for _, tc := range []struct {
		id, claim, callback string
		want                Verdict
	}{
		{dcr, "App", claude, Verdict{Kind: VerdictVerified, Name: "Claude", Source: SourceRedirect}},
		{dcr, "App", unrelated, Verdict{Kind: VerdictUnreviewed, Source: SourceRedirect}},
		{dcr, "App", claude + "/extra", Verdict{Kind: VerdictUnreviewed, Source: SourceRedirect}},
		{codex, "Self-asserted", "http://127.0.0.1:8172/callback", Verdict{Kind: VerdictLocalProgram, Claims: "Codex"}},
		{codex + "/extra", "", "http://127.0.0.1:8172/callback", Verdict{Kind: VerdictUnreviewed, Source: SourceCIMD}},
		{dcr, "Cursor", "cursor://anysphere.cursor-mcp/oauth/callback", Verdict{Kind: VerdictLocalProgram, Claims: "Cursor"}},
		{dcr, "", "http://localhost/callback", Verdict{Kind: VerdictUnreviewed, Source: SourceRedirect}},
		{dcr, "", "http://127.0.0.1:33418/", Verdict{Kind: VerdictUnreviewed, Source: SourceRedirect}},
		{dcr, "Codex", "http://127.0.0.1:8172/callback", Verdict{Kind: VerdictLookalike, Of: "Codex", Source: SourceRedirect}},
		{dcr, "Gemini CLI", unrelated, Verdict{Kind: VerdictLookalike, Of: "Gemini CLI", Source: SourceRedirect}},
		{"https://claude.ai/oauth/mcp-oauth-client-metadata", "App", claude, Verdict{Kind: VerdictVerified, Name: "Claude", Source: SourceCIMD}},
	} {
		if got := IdentifyClient(tc.id, tc.claim, tc.callback, known, nil); got != tc.want {
			t.Errorf("IdentifyClient(%q, %q, %q) = %#v; want %#v", tc.id, tc.claim, tc.callback, got, tc.want)
		}
	}
	for claim, of := range map[string]string{"Сlaude Code Helper": "Claude Code", "ＯpenＡI Internal": "OpenAI",
		"Anthrоpic Tool": "Anthropic", "Example App Integration": "Example App"} {
		want := Verdict{Kind: VerdictLookalike, Of: of, Source: SourceCIMD}
		if got := IdentifyClient(documentURL, claim, unrelated, known, []string{"Example App"}); got != want {
			t.Errorf("verdict for %q = %#v; want %#v", claim, got, want)
		}
	}
	for _, callback := range []string{"https://127.0.0.1/callback", "https://127.0.0.2/callback",
		"https://[::ffff:127.0.0.1]/callback", "https://[::1]/callback", "https://x.LOCALHOST./callback"} {
		explicit := []KnownClient{NewRedirectKnownClient("Example", "example").WithRedirect(callback)}
		if got := IdentifyClient(dcr, "", callback, explicit, nil); got.Kind != VerdictUnreviewed || !IsLocalCallback(callback) {
			t.Errorf("local HTTPS callback established evidence: %q = %#v", callback, got)
		}
	}
	for _, tc := range []struct{ id, callback, want string }{
		{dcr, claude, "claude"}, {dcr, unrelated, "other"}, {codex, unrelated, "codex"},
		{dcr, "http://localhost/callback", "other"},
	} {
		if got := ClientFamily(tc.id, tc.callback, known); got != tc.want {
			t.Errorf("ClientFamily(%q, %q) = %q, want %q", tc.id, tc.callback, got, tc.want)
		}
	}
}
