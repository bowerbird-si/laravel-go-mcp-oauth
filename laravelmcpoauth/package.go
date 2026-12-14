package laravelmcpoauth

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/schedule"
)

// Package installs the OAuth components for the application's user type.
type Package[U auth.Authenticatable] struct {
	options []Option
}

var _ laravel.Package = (*Package[auth.Authenticatable])(nil)

// Option configures an OAuth installation. User-specific options must use the
// same user type as New.
type Option interface {
	apply(*service, any) error
}

type option func(*service)

func (f option) apply(s *service, _ any) error {
	f(s)
	return nil
}

type userOption[U auth.Authenticatable] func(*userService[U])

func (f userOption[U]) apply(_ *service, users any) error {
	typed, ok := users.(*userService[U])
	if !ok {
		return errors.New("OAuth option uses a different user type than the package")
	}
	f(typed)
	return nil
}

// New constructs a Laravel package for U with the supplied options.
func New[U auth.Authenticatable](options ...Option) *Package[U] {
	return &Package[U]{options: slices.Clone(options)}
}

// WithConfig changes configuration after reading MCP_OAUTH_* variables.
func WithConfig(change func(*Config)) Option {
	return option(func(s *service) {
		cfg := s.store.config
		cfg.Scopes = slices.Clone(cfg.Scopes)
		change(&cfg)
		cfg.Scopes = slices.Clone(cfg.Scopes)
		s.store.config = cfg
	})
}

// WithCanApprove sets the account policy for browser approval.
func WithCanApprove[U auth.Authenticatable](check func(context.Context, *U) (bool, error)) Option {
	return userOption[U](func(u *userService[U]) { u.canApprove = check })
}

// WithCanUse sets the account policy checked on each authenticated MCP request.
func WithCanUse[U auth.Authenticatable](check func(context.Context, *U) (bool, error)) Option {
	return userOption[U](func(u *userService[U]) { u.canUse = check })
}

// WithRegisterURL adds the application's create-account link to the approval page.
func WithRegisterURL(url string) Option {
	return option(func(s *service) { s.registerURL = url })
}

// WithOnGrant runs a hook after an approval commits, including reused grants.
func WithOnGrant(hook func(context.Context, Grant) error) Option {
	return option(func(s *service) { s.onGrant = hook })
}

// WithKnownClient adds a trusted client definition to the built-in list.
func WithKnownClient(client mcpoauth.KnownClient) Option {
	client.RedirectURIs = slices.Clone(client.RedirectURIs)
	return option(func(s *service) { s.registry.known = append(s.registry.known, client) })
}

// WithDocuments sets the Client ID Metadata Document fetcher.
func WithDocuments(documents mcpoauth.DocumentFetcher) Option {
	return option(func(s *service) { s.registry.documents = documents })
}

// WithUserDisplay supplies the name and optional email shown for a signed-in account.
func WithUserDisplay[U auth.Authenticatable](display func(*U) UserDisplay) Option {
	return userOption[U](func(u *userService[U]) { u.display = display })
}

// WithScopeLabel supplies approval-page wording for a scope.
func WithScopeLabel(scope, label string) Option {
	return option(func(s *service) { s.scopeLabels[scope] = label })
}

// WithProtectName adds a display name to lookalike detection.
func WithProtectName(name string) Option {
	return option(func(s *service) { s.protected = append(s.protected, name) })
}

// WithIntegerUserIDs binds account IDs as signed integers in app-owned tables.
func WithIntegerUserIDs() Option {
	return option(func(s *service) { s.store.integerUserIDs = true })
}

// WithUsers replaces the provider used to look up accounts for OAuth bearer authentication.
func WithUsers[U auth.Authenticatable](users auth.Users[U]) Option {
	return userOption[U](func(u *userService[U]) { u.users = users })
}

// PersonalAccessToken is an application-verified credential for this resource.
type PersonalAccessToken[U auth.Authenticatable] struct {
	// ID is the stable, non-secret record identifier.
	ID string
	// User is the verified account.
	User *U
	// Scopes are the allowed OAuth scope tokens.
	Scopes []string
}

// PersonalAccessTokenResolver verifies a credential and returns nil on a miss.
type PersonalAccessTokenResolver[U auth.Authenticatable] func(context.Context, mcpoauth.Secret) (*PersonalAccessToken[U], error)

// WithPersonalAccessTokens routes bearer credentials with prefix to the application's resolver.
func WithPersonalAccessTokens[U auth.Authenticatable](prefix string, resolve PersonalAccessTokenResolver[U]) Option {
	return userOption[U](func(u *userService[U]) {
		u.patEnabled = true
		u.patPrefix, u.resolvePAT = prefix, resolve
	})
}

type service struct {
	store       store
	registry    ClientRegistry
	urls        mcpoauth.URLs
	app         config.App
	registerURL string
	onGrant     func(context.Context, Grant) error
	scopeLabels map[string]string
	protected   []string
}

type userService[U auth.Authenticatable] struct {
	base               *service
	users              auth.Users[U]
	canApprove, canUse func(context.Context, *U) (bool, error)
	display            func(*U) UserDisplay
	patEnabled         bool
	patPrefix          string
	resolvePAT         PersonalAccessTokenResolver[U]
}

func (u *userService[U]) validate() error {
	if u.users == nil {
		return errors.New("OAuth user provider is nil")
	}
	if u.patEnabled {
		prefix := u.patPrefix
		other := u.base.store.config.TokenPrefix
		if !mcpoauth.SafePrefix(prefix, "_-") || len(prefix) > mcpoauth.MaxTokenLen ||
			strings.HasPrefix(prefix, other) || strings.HasPrefix(other, prefix) || u.resolvePAT == nil {
			return errors.New("personal access tokens require a valid prefix disjoint from TokenPrefix and a resolver")
		}
	}
	return nil
}

// Register builds and installs fresh per-application state and registers the
// routes, views, migrations and console commands.
func (p *Package[U]) Register(app *laravel.Registrar) error {
	cfg := DefaultConfig()
	cfg.readFrom(app.Env())
	if err := app.Env().Err(); err != nil {
		return err
	}
	s := &service{
		store:       store{config: cfg},
		registry:    ClientRegistry{known: mcpoauth.BuiltInKnownClients()},
		app:         app.Config().App,
		scopeLabels: make(map[string]string),
	}
	u := &userService[U]{base: s, users: auth.ModelUsers[U]{}}
	for _, opt := range p.options {
		if opt != nil {
			if err := opt.apply(s, u); err != nil {
				return err
			}
		}
	}
	cfg = s.store.config
	if err := cfg.Validate(s.app); err != nil {
		return fmt.Errorf("laravelmcpoauth: %w", err)
	}
	if err := u.validate(); err != nil {
		return fmt.Errorf("laravelmcpoauth: %w", err)
	}
	if cfg.Migrations && s.store.integerUserIDs {
		return errors.New("laravelmcpoauth: WithIntegerUserIDs requires Migrations=false")
	}
	if docs, fake := s.registry.documents.(*mcpoauth.FakeDocuments); fake && (s.app.Env != config.Testing || docs == nil) {
		return errors.New("laravelmcpoauth: FakeDocuments requires APP_ENV=testing and a non-nil fetcher")
	}
	if s.registry.documents == nil {
		if s.app.Env == config.Testing {
			s.registry.documents = mcpoauth.NewFakeDocuments()
		} else {
			s.registry.documents = mcpoauth.NewHTTPDocuments()
		}
	}
	s.store.config = cfg
	s.registry.store = s.store
	s.urls = mcpoauth.NewURLs(s.app.URL, cfg.ResourcePath, cfg.RoutePrefix)

	if cfg.Migrations {
		migrations, err := Migrations(cfg.TablePrefix)
		if err != nil {
			return err
		}
		app.Migrations(migrations...)
	}
	app.Services(s)
	app.Services(u)
	app.Views("mcp-oauth", packageViews())
	app.Bare(s.machineRoutes)
	app.Web(u.browserRoutes)
	app.Commands(pruneCommand{}, clientsCommand{})
	if cfg.SchedulePrune {
		app.Schedule(func(_ context.Context, schedule *schedule.Schedule) {
			schedule.Command("mcp-oauth:prune").Daily()
		})
	}
	return nil
}

func serviceFrom(ctx context.Context) *service {
	return laravel.ServicesOf[*service](ctx)
}

func userServiceFrom[U auth.Authenticatable](ctx context.Context) *userService[U] {
	return laravel.ServicesOf[*userService[U]](ctx)
}
