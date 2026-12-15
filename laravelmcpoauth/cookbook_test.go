package laravelmcpoauth_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"github.com/bowerbird-si/laravel-go-mcp-oauth/laravelmcpoauth"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type cookbookUser struct {
	ID     string
	Name   string
	Email  string
	Active bool
}

func (u cookbookUser) AuthIdentifier() string    { return u.ID }
func (u cookbookUser) AuthPassword() string      { return "" }
func (u cookbookUser) AuthRememberToken() string { return "" }

type cookbookUsers struct {
	byID map[string]cookbookUser
}

func (m *cookbookUsers) Find(_ context.Context, id string) (*cookbookUser, error) {
	u, ok := m.byID[id]
	if !ok {
		return nil, nil
	}
	return &u, nil
}

func (m *cookbookUsers) FindForLogin(context.Context, string) (*cookbookUser, error) { return nil, nil }
func (m *cookbookUsers) FindByEmail(context.Context, string) (*cookbookUser, error)  { return nil, nil }
func (m *cookbookUsers) UpdatePassword(context.Context, *cookbookUser, string) error { return nil }
func (m *cookbookUsers) UpdateRememberToken(context.Context, *cookbookUser, string) error {
	return nil
}

func TestCookbookRoutesScopesPATConnectionsAndReplay(t *testing.T) {
	t.Parallel()

	alice := cookbookUser{ID: "u-alice", Name: "Jane Van Placeholder", Email: "jane@app.example", Active: true}
	users := &cookbookUsers{byID: map[string]cookbookUser{alice.ID: alice}}

	app := laraveltest.New(t, laravel.Options{
		Drivers: []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{
			laravelmcpoauth.New[cookbookUser](
				laravelmcpoauth.WithConfig(func(cfg *laravelmcpoauth.Config) {
					cfg.Scopes = []string{"mcp", "mcp:write"}
				}),
				laravelmcpoauth.WithUsers[cookbookUser](users),
				laravelmcpoauth.WithUserDisplay(func(user *cookbookUser) laravelmcpoauth.UserDisplay {
					return laravelmcpoauth.UserDisplay{Name: user.Name, Email: user.Email}
				}),
				laravelmcpoauth.WithScopeLabel("mcp", "Read your workspace items"),
				laravelmcpoauth.WithScopeLabel("mcp:write", "Create and edit workspace items"),
				laravelmcpoauth.WithProtectName("Acme Workspace"),
				laravelmcpoauth.WithKnownClient(
					mcpoauth.NewCIMDKnownClient("https://assistant.example/client.json", "Example Assistant").
						WithRedirect("https://assistant.example/callback"),
				),
				laravelmcpoauth.WithCanApprove(func(_ context.Context, user *cookbookUser) (bool, error) {
					return user.Active, nil
				}),
				laravelmcpoauth.WithCanUse(func(_ context.Context, user *cookbookUser) (bool, error) {
					return user.Active, nil
				}),
				laravelmcpoauth.WithPersonalAccessTokens("pat_", func(_ context.Context, token mcpoauth.Secret) (*laravelmcpoauth.PersonalAccessToken[cookbookUser], error) {
					if token.Expose() != "pat_workspace_read" {
						return nil, nil
					}
					u := alice
					return &laravelmcpoauth.PersonalAccessToken[cookbookUser]{
						ID:     "pat-record-1",
						User:   &u,
						Scopes: []string{"mcp"},
					}, nil
				}),
			),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(auth.Session[cookbookUser]{})
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Middleware(
					laravelmcpoauth.Authenticate[cookbookUser](
						laravelmcpoauth.AllowGuestMethods("server/discover"),
						laravelmcpoauth.RequireScopes("mcp"),
					),
				).Post("/mcp", func(r *web.Request) *web.Response {
					if grant, ok := laravelmcpoauth.GrantFrom(r); ok {
						user := auth.User[cookbookUser](r)
						return web.JSON(map[string]any{
							"user_id":   user.AuthIdentifier(),
							"client_id": grant.ClientID,
							"scopes":    grant.Scopes,
							"pat":       grant.IsPersonalAccessToken(),
						})
					}
					return web.JSON(map[string]any{"jsonrpc": "2.0", "result": "ok", "id": 1})
				})

				route.Middleware(
					laravelmcpoauth.Authenticate[cookbookUser](laravelmcpoauth.RequireScopes("mcp", "mcp:write")),
				).Post("/mcp/write", func(r *web.Request) *web.Response {
					return web.JSON(map[string]bool{"ok": true})
				})
			},
		},
	},
		laraveltest.Env(map[string]string{
			"APP_URL":      "https://app.example",
			"DATABASE_URL": "sqlite::memory:",
		}),
		laraveltest.RefreshDatabase,
	)

	// Guest method passes without a token; other methods receive 401 with discovery challenge.
	app.PostJSON("/mcp", map[string]any{"jsonrpc": "2.0", "method": "server/discover", "id": 1}).AssertOK()
	unauth := app.PostJSON("/mcp", map[string]any{"jsonrpc": "2.0", "method": "tools/list", "id": 1})
	unauth.AssertStatus(http.StatusUnauthorized)
	if !strings.Contains(unauth.Header.Get("WWW-Authenticate"), `resource_metadata="https://app.example/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("missing resource_metadata in challenge: %q", unauth.Header.Get("WWW-Authenticate"))
	}

	// Personal access token authenticates on /mcp and gets 403 insufficient_scope on /mcp/write.
	patRes := app.WithToken("pat_workspace_read").
		PostJSON("/mcp", map[string]any{"jsonrpc": "2.0", "method": "tools/list", "id": 1})
	patRes.AssertOK()
	if !strings.Contains(patRes.Body, `"pat":true`) {
		t.Fatalf("expected PAT grant marker in body: %s", patRes.Body)
	}
	writeRes := app.WithToken("pat_workspace_read").
		PostJSON("/mcp/write", map[string]any{"jsonrpc": "2.0", "method": "tools/call", "id": 2})
	writeRes.AssertStatus(http.StatusForbidden)
	if !strings.Contains(writeRes.Header.Get("WWW-Authenticate"), `scope="mcp:write"`) {
		t.Fatalf("expected missing scope in 403 challenge: %q", writeRes.Header.Get("WWW-Authenticate"))
	}

	// Issue OAuth test tokens, list connections, refresh, and trigger replay revocation.
	tokens, err := laravelmcpoauth.Testing(app.Context()).TokenFor(alice)
	if err != nil {
		t.Fatalf("TokenFor: %v", err)
	}
	connections, err := laravelmcpoauth.Connections(app.Context(), alice)
	if err != nil || len(connections) != 1 || connections[0].ID != tokens.GrantID {
		t.Fatalf("Connections = %+v, err = %v", connections, err)
	}

	app.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens.Refresh},
		"client_id":     {tokens.ClientID},
	}).AssertOK()

	app.Travel(3 * time.Minute)
	app.Post("/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokens.Refresh},
		"client_id":     {tokens.ClientID},
	}).AssertStatus(http.StatusBadRequest)

	if err := laravelmcpoauth.Testing(app.Context()).AssertRevoked(tokens.GrantID); err != nil {
		t.Fatalf("AssertRevoked: %v", err)
	}
}
