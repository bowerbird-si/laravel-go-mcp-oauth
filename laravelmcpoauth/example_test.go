package laravelmcpoauth_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-mcp-oauth/laravelmcpoauth"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type exampleUser struct{ ID string }

func (u exampleUser) AuthIdentifier() string  { return u.ID }
func (exampleUser) AuthPassword() string      { return "" }
func (exampleUser) AuthRememberToken() string { return "" }

func ExampleDefaultConfig() {
	cfg := laravelmcpoauth.DefaultConfig()
	fmt.Println(cfg.ResourcePath, cfg.Scopes[0])
	// Output: /mcp mcp
}

func ExampleNew() {
	_ = laravel.Options{
		Packages: []laravel.Package{
			laravelmcpoauth.New[exampleUser](
				laravelmcpoauth.WithConfig(func(cfg *laravelmcpoauth.Config) {
					cfg.Scopes = []string{"mcp", "mcp:write"}
				}),
			),
		},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Middleware(laravelmcpoauth.Authenticate[exampleUser](
					laravelmcpoauth.RequireScopes("mcp"),
				)).Any("/mcp", func(r *web.Request) *web.Response {
					grant := laravelmcpoauth.MustGrant(r)
					return web.JSON(map[string]bool{"write": grant.Can("mcp:write")})
				})
				route.Middleware(auth.Via(laravelmcpoauth.Tokens[exampleUser]())).
					Get("/account", func(r *web.Request) *web.Response {
						return web.Text(auth.User[exampleUser](r).ID)
					})
			},
		},
	}
}
