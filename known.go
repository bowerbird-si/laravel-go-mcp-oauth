package mcpoauth

import (
	"slices"
	"strings"
)

// KnownClient ties a configured display name to an exact client ID or callback.
type KnownClient struct {
	// Name is the configured display name.
	Name string
	// Family is the label used for analytics.
	Family string
	// ClientID is the exact client ID metadata URL, or empty for a callback-based identity.
	ClientID string
	// RedirectURIs contains known callbacks.
	RedirectURIs []string
}

// NewCIMDKnownClient defines an identity from its exact public client ID metadata URL.
func NewCIMDKnownClient(rawURL, name string) KnownClient {
	words := strings.FieldsFunc(name, func(r rune) bool {
		return r > 127 || !asciiAlphanumeric(byte(r))
	})
	family := strings.ToLower(strings.Join(words, "-"))
	family = strings.TrimRight(family[:min(len(family), 24)], "-")
	return KnownClient{Name: name, Family: family, ClientID: rawURL}
}

// NewRedirectKnownClient defines an identity from its selected callback.
func NewRedirectKnownClient(name, family string) KnownClient {
	return KnownClient{Name: name, Family: family}
}

// WithRedirect returns a copy with another callback. Loopback alone cannot establish identity.
func (client KnownClient) WithRedirect(raw string) KnownClient {
	client.RedirectURIs = append(slices.Clone(client.RedirectURIs), raw)
	return client
}

// BuiltInKnownClients returns a fresh copy of the built-in identity list.
func BuiltInKnownClients() []KnownClient {
	vscode := NewCIMDKnownClient("https://vscode.dev/oauth/client-metadata.json", "Visual Studio Code").
		WithRedirect("http://127.0.0.1:33418/").WithRedirect("https://vscode.dev/redirect")
	vscode.Family = "vscode"

	return []KnownClient{
		NewCIMDKnownClient("https://claude.ai/oauth/mcp-oauth-client-metadata", "Claude").
			WithRedirect("https://claude.ai/api/mcp/auth_callback"),
		NewRedirectKnownClient("Claude", "claude").WithRedirect("https://claude.com/api/mcp/auth_callback"),
		NewCIMDKnownClient("https://claude.ai/oauth/claude-code-client-metadata", "Claude Code").
			WithRedirect("http://localhost/callback").WithRedirect("http://127.0.0.1/callback"),
		NewRedirectKnownClient("ChatGPT", "chatgpt").
			WithRedirect("https://chatgpt.com/connector_platform_oauth_redirect").
			WithRedirect("https://platform.openai.com/apps-manage/oauth"),
		NewCIMDKnownClient("https://chatgpt.com/oauth/codex/client.json", "Codex").
			WithRedirect("http://127.0.0.1/callback").WithRedirect("http://localhost/callback"),
		NewCIMDKnownClient("https://cursor.com/oauth/mcp-client.json", "Cursor").
			WithRedirect("https://www.cursor.com/agents/mcp/oauth/callback").
			WithRedirect("https://www.cursor.com/bot/mcp/oauth/callback").
			WithRedirect("http://localhost:8787/callback").WithRedirect("http://127.0.0.1:8787/callback"),
		NewRedirectKnownClient("Cursor", "cursor").WithRedirect("cursor://anysphere.cursor-mcp/oauth/callback"),
		vscode,
		NewRedirectKnownClient("VS Code", "vscode").WithRedirect("https://insiders.vscode.dev/redirect"),
		NewRedirectKnownClient("Gemini CLI", "gemini-cli"),
		NewRedirectKnownClient("MCP Inspector", "mcp-inspector"),
	}
}

// Source identifies the evidence or host displayed on an approval page.
type Source uint8

const (
	// SourceCIMD identifies a client ID metadata document URL.
	SourceCIMD Source = iota + 1
	// SourceRedirect identifies the selected redirect URI.
	SourceRedirect
)

// VerdictKind describes the outcome of an identity assessment.
type VerdictKind uint8

const (
	// VerdictVerified indicates that the selected HTTPS callback is tied to a known client.
	VerdictVerified VerdictKind = iota + 1
	// VerdictLocalProgram indicates a known registration using a local or native callback.
	VerdictLocalProgram
	// VerdictUnreviewed indicates no established identity or detected imitation.
	VerdictUnreviewed
	// VerdictLookalike indicates an unreviewed name resembling a protected name.
	VerdictLookalike
)

// Verdict holds the client identity assessment for an approval page.
type Verdict struct {
	// Kind is the outcome of the assessment.
	Kind VerdictKind
	// Name is the configured display name for a verified client.
	Name string
	// Claims is the configured name claimed by a local program.
	Claims string
	// Of is the protected name imitated by a lookalike.
	Of string
	// Source identifies the evidence or host to show when applicable.
	Source Source
}

// IdentifyClient assesses a resolved client after the caller matches the selected callback
// against the registration. Pass an empty clientName when the client has no claimed name.
func IdentifyClient(clientID, clientName, selectedRedirect string, known []KnownClient, protected []string) Verdict {
	source := clientSource(clientID)
	if ValidateRedirectURI(selectedRedirect) == nil {
		if client, evidenceSource := knownEvidence(clientID, selectedRedirect, known, source); client != nil {
			if IsLocalCallback(selectedRedirect) {
				return Verdict{Kind: VerdictLocalProgram, Claims: client.Name}
			}
			return Verdict{Kind: VerdictVerified, Name: client.Name, Source: evidenceSource}
		}
	}
	if clientName != "" {
		names := make([]string, 0, len(known)+len(protected)+2)
		for _, client := range known {
			names = append(names, client.Name)
		}
		names = append(names, "Anthropic", "OpenAI")
		names = append(names, protected...)
		if match := LookalikeOf(clientName, names); match != "" {
			return Verdict{Kind: VerdictLookalike, Of: match, Source: source}
		}
	}
	return Verdict{Kind: VerdictUnreviewed, Source: source}
}

// ClientFamily returns the analytics family for an exact known client ID or selected callback.
func ClientFamily(clientID, selectedRedirect string, known []KnownClient) string {
	if client, _ := knownEvidence(clientID, selectedRedirect, known, clientSource(clientID)); client != nil {
		return client.Family
	}
	return "other"
}

func clientSource(clientID string) Source {
	if IsDocumentURL(clientID) {
		return SourceCIMD
	}
	return SourceRedirect
}

func knownEvidence(clientID, selected string, known []KnownClient, source Source) (*KnownClient, Source) {
	if source == SourceCIMD {
		for i := range known {
			if known[i].ClientID == clientID {
				return &known[i], SourceCIMD
			}
		}
	}
	if callback, ok := parseURI(selected); ok && isLoopbackHost(callback.host) &&
		(strings.EqualFold(callback.scheme, "https") || strings.EqualFold(callback.scheme, "http")) {
		return nil, 0
	}
	for i := range known {
		for _, registered := range known[i].RedirectURIs {
			if MatchRedirectURI(registered, selected) {
				return &known[i], SourceRedirect
			}
		}
	}
	return nil, 0
}
