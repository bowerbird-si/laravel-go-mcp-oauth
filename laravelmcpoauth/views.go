package laravelmcpoauth

import (
	"embed"
	"io/fs"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
)

//go:embed resources/views/*.html
var rawViews embed.FS

func packageViews() fs.FS {
	views, err := fs.Sub(rawViews, "resources/views")
	if err != nil {
		panic(err)
	}
	return views
}

// UserDisplay is the account name and optional email shown during approval.
type UserDisplay struct {
	// Name is the account's display name.
	Name string
	// Email is the account's optional email address.
	Email string
}

// ScopeLine holds the scope token and its description on the approval page.
type ScopeLine struct {
	// Scope is the OAuth scope token.
	Scope string
	// Label is the description shown to the account.
	Label string
}

// AppDisplay identifies the selected client and callback on the approval page.
type AppDisplay struct {
	// Name is a known client name or its display host.
	Name string
	// Verdict classifies the registration and selected callback.
	Verdict string
	// Host identifies the client metadata or callback host.
	Host string
	// Local says the callback points to a program on this computer.
	Local bool
	// ClaimedName is a self-asserted or known local program name.
	ClaimedName string
	// Imitates is a protected name copied by a lookalike.
	Imitates string
}

// ApprovalView is the data supplied to the namespaced approval template.
type ApprovalView struct {
	// ServiceName is the host application's configured name.
	ServiceName string
	// App identifies the client and selected callback.
	App AppDisplay
	// User holds the account display data for signed-in people.
	User *UserDisplay
	// Available is true when the current account may approve.
	Available bool
	// Scopes describes the capabilities being approved.
	Scopes []ScopeLine
	// SignInURL starts the application's login flow.
	SignInURL string
	// RegisterURL is the optional create-account link.
	RegisterURL string
	// DecideURL receives the approval form.
	DecideURL string
	// CSRFToken is the session token submitted in the form.
	CSRFToken string
}

func (s *service) displayClient(client Client, redirect string) AppDisplay {
	claimed := ""
	if client.Name != nil {
		claimed = mcpoauth.CleanName(*client.Name)
	}
	verdict := mcpoauth.IdentifyClient(client.ClientID, claimed, redirect, s.registry.known, s.protected)
	host := mcpoauth.DisplayHost(redirect)
	if client.Registration == "cimd" && !(verdict.Kind == mcpoauth.VerdictVerified && verdict.Source == mcpoauth.SourceRedirect) {
		host = mcpoauth.DisplayHost(client.ClientID)
	}
	if host == "" {
		host = "Local application"
	}
	display := AppDisplay{Name: host, Host: host, Local: mcpoauth.IsLocalCallback(redirect)}
	switch verdict.Kind {
	case mcpoauth.VerdictVerified:
		display.Name, display.Verdict = verdict.Name, "Verified"
	case mcpoauth.VerdictLocalProgram:
		display.ClaimedName, display.Verdict = verdict.Claims, "LocalProgram"
	case mcpoauth.VerdictLookalike:
		display.ClaimedName, display.Verdict, display.Imitates = claimed, "Lookalike", verdict.Of
	default:
		display.ClaimedName, display.Verdict = claimed, "Unreviewed"
	}
	return display
}

func (s *service) scopeLines(scopes []string) []ScopeLine {
	lines := make([]ScopeLine, 0, len(scopes))
	for _, scope := range scopes {
		label, ok := s.scopeLabels[scope]
		if !ok {
			switch scope {
			case "mcp":
				label = "Use this server on your behalf."
			case mcpoauth.OfflineAccess:
				label = "Keep access when you are away."
			default:
				label = scope
			}
		}
		lines = append(lines, ScopeLine{Scope: scope, Label: label})
	}
	return lines
}
