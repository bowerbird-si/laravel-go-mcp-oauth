package laravelmcpoauth

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/web"
)

const (
	storeUnavailable = "The OAuth token store is temporarily unavailable."
	patUnavailable   = "Personal access token verification is temporarily unavailable."
)

// McpGrant is the credential's checked authorization for the request.
type McpGrant struct {
	// ID is the OAuth grant ID or application-supplied PAT record ID.
	ID string
	// ClientID is the public OAuth client ID, empty for a PAT.
	ClientID string
	// ClientFamily is the analytics label recorded at OAuth approval.
	ClientFamily string
	// Scopes contains the permissions granted by this credential.
	Scopes []string
	// UserID is the application's account ID.
	UserID   string
	personal bool
}

// IsPersonalAccessToken reports whether the grant came from a PAT resolver.
func (g McpGrant) IsPersonalAccessToken() bool { return g.personal }

// Can reports whether the grant includes a scope.
func (g McpGrant) Can(scope string) bool { return slices.Contains(g.Scopes, scope) }

// String describes an OAuth grant and redacts personal access grant data.
func (g McpGrant) String() string {
	if g.personal {
		return "McpGrant{personal_access_token:true}"
	}
	return fmt.Sprintf("McpGrant{ID:%q, ClientID:%q, ClientFamily:%q, Scopes:%q, UserID:%q}",
		g.ID, g.ClientID, g.ClientFamily, g.Scopes, g.UserID)
}

// GoString redacts personal access grant data in Go syntax formatting.
func (g McpGrant) GoString() string { return g.String() }

type grantKey struct{}
type checkedUserKey[U any] struct{}

// GrantFrom returns the checked grant and whether the context carries one.
func GrantFrom(ctx context.Context) (McpGrant, bool) {
	g, ok := ctx.Value(grantKey{}).(McpGrant)
	g.Scopes = slices.Clone(g.Scopes)
	return g, ok
}

// MustGrant returns the checked grant, panicking outside an authenticated MCP request.
func MustGrant(ctx context.Context) McpGrant {
	g, ok := GrantFrom(ctx)
	if !ok {
		panic("laravelmcpoauth: no OAuth grant in context")
	}
	return g
}

// UserFrom returns the authenticated user attached by Authenticate, or nil.
func UserFrom[U auth.Authenticatable](ctx context.Context) *U {
	user, _ := ctx.Value(checkedUserKey[U]{}).(*U)
	return user
}

type authenticateSettings struct {
	guestMethods, scopes, origins []string
}

// AuthenticateOption configures MCP route authentication.
type AuthenticateOption func(*authenticateSettings)

// AllowGuestMethods permits the named single-message JSON-RPC methods without a bearer.
func AllowGuestMethods(methods ...string) AuthenticateOption {
	methods = slices.Clone(methods)
	return func(o *authenticateSettings) { o.guestMethods = append(o.guestMethods, methods...) }
}

// RequireScopes requires each listed scope.
func RequireScopes(scopes ...string) AuthenticateOption {
	scopes = slices.Clone(scopes)
	return func(o *authenticateSettings) {
		for _, scope := range scopes {
			if !mcpoauth.ValidScopeToken(scope) {
				panic("laravelmcpoauth: invalid required OAuth scope")
			}
			if !slices.Contains(o.scopes, scope) {
				o.scopes = append(o.scopes, scope)
			}
		}
	}
}

// AllowedOrigins permits additional serialized HTTP origins.
func AllowedOrigins(origins ...string) AuthenticateOption {
	origins = slices.Clone(origins)
	return func(o *authenticateSettings) { o.origins = append(o.origins, origins...) }
}

// Authenticate protects an MCP route and attaches the checked user and grant.
// It issues OAuth challenges and supports opt-in guest JSON-RPC methods.
func Authenticate[U auth.Authenticatable](options ...AuthenticateOption) web.Middleware {
	var settings authenticateSettings
	for _, opt := range options {
		if opt != nil {
			opt(&settings)
		}
	}
	return web.MiddlewareFunc(func(r *web.Request, next web.Next) (res *web.Response) {
		u := userServiceFrom[U](r)
		origin, allowed := checkOrigin(r, u.base.urls.Issuer, settings.origins)
		if r.Method == http.MethodOptions {
			return preflight(origin, allowed)
		}
		defer func() {
			if res == nil {
				return
			}
			if res.Header == nil {
				res.Header = make(http.Header)
			}
			appendHeaderFields(res.Header, "Vary", "Origin")
			if allowed && origin != "" {
				res.Header.Set("Access-Control-Allow-Origin", origin)
				appendHeaderFields(res.Header, "Access-Control-Expose-Headers", "WWW-Authenticate", "Mcp-Session-Id")
			}
		}()
		if !allowed {
			return fail(403, "invalid_origin", "The request origin is not allowed.").json()
		}
		raw, status := preserveBody(r)
		if status != 0 {
			return fail(status, "invalid_request", "The request body could not be loaded.").json()
		}
		contentTypes := r.Header.Values("Content-Type")
		if len(contentTypes) == 1 && mcpoauth.IsGuestMessage(r.Method, contentTypes[0], true, raw, settings.guestMethods) {
			return next(r)
		}
		accepted, unavailable := u.checkAccess(r)
		if unavailable != "" {
			return authUnavailable(unavailable).json()
		}
		if accepted == nil {
			return u.base.unauthorized(settings.scopes, len(r.Header.Values("Authorization")) != 0)
		}
		var missing []string
		for _, scope := range settings.scopes {
			if !accepted.grant.Can(scope) {
				missing = append(missing, scope)
			}
		}
		if len(missing) != 0 {
			header, err := mcpoauth.InsufficientScopeChallenge(u.base.urls.ResourceMetadata, missing)
			if err != nil {
				return authUnavailable(storeUnavailable).json()
			}
			return fail(403, "insufficient_scope", "The grant does not include every required scope.").json().
				WithHeader("WWW-Authenticate", header)
		}
		live, err := u.recordUse(r, accepted)
		if err != nil {
			return authUnavailable(storeUnavailable).json()
		}
		if !live {
			return u.base.unauthorized(settings.scopes, true)
		}
		ctx := context.WithValue(r.Context(), grantKey{}, accepted.grant)
		ctx = context.WithValue(ctx, checkedUserKey[U]{}, accepted.user)
		return next(r.WithContext(auth.WithUser(ctx, accepted.user)))
	})
}

// Tokens returns a bearer request guard suitable for auth.Via.
func Tokens[U auth.Authenticatable]() func(*web.Request) (*U, error) {
	return func(r *web.Request) (*U, error) {
		u := userServiceFrom[U](r)
		if _, ok := checkOrigin(r, u.base.urls.Issuer, nil); !ok {
			return nil, nil
		}
		accepted, problem := u.checkAccess(r)
		if problem != "" {
			return nil, guardUnavailable(problem)
		}
		if accepted == nil {
			return nil, nil
		}
		live, err := u.recordUse(r, accepted)
		if err != nil {
			return nil, guardUnavailable(storeUnavailable)
		}
		if !live {
			return nil, nil
		}
		return accepted.user, nil
	}
}

type acceptedGrant[U auth.Authenticatable] struct {
	user  *U
	grant McpGrant
	token *tokenRecord
}

func (u *userService[U]) checkAccess(r *web.Request) (*acceptedGrant[U], string) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return nil, ""
	}
	bearer := r.BearerToken()
	if !mcpoauth.FitsToken(bearer) {
		return nil, ""
	}
	if u.patEnabled && strings.HasPrefix(bearer, u.patPrefix) {
		secret, ok := mcpoauth.ParsePersonalAccessAuthorization(values[0])
		if !ok {
			return nil, ""
		}
		return u.checkPAT(r, secret)
	}

	s := u.base.store
	token, err := s.findToken(r, "access_hash", mcpoauth.DigestToken(bearer))
	if err != nil {
		return nil, storeUnavailable
	}
	if !accessLive(token, date.Now(r)) {
		return nil, ""
	}
	grant, err := readOne(r, s.activeGrant(token.grantID), grantProjection)
	if err != nil {
		return nil, storeUnavailable
	}
	if grant == nil {
		return nil, ""
	}
	user, err := u.users.Find(db.Writer(r), grant.UserID)
	if err != nil {
		return nil, storeUnavailable
	}
	ok, err := u.allowedUser(r, user)
	if err != nil {
		return nil, storeUnavailable
	}
	if !ok {
		return nil, ""
	}
	client, err := readOne(r, s.row(clientsTable, grant.ClientID), clientProjection)
	if err != nil {
		return nil, storeUnavailable
	}
	if client == nil {
		return nil, ""
	}
	return &acceptedGrant[U]{user: user, token: token, grant: McpGrant{
		ID: grant.ID, ClientID: client.ClientID, ClientFamily: grant.Family,
		Scopes: grant.Scopes, UserID: grant.UserID,
	}}, ""
}

func (u *userService[U]) checkPAT(ctx context.Context, secret mcpoauth.Secret) (*acceptedGrant[U], string) {
	resolved, err := u.resolvePAT(ctx, secret)
	if err != nil {
		return nil, patUnavailable
	}
	if resolved == nil {
		return nil, ""
	}
	ok, err := u.allowedUser(ctx, resolved.User)
	if err != nil {
		return nil, patUnavailable
	}
	if !ok {
		return nil, ""
	}
	if strings.TrimSpace(resolved.ID) == "" || strings.TrimSpace(resolved.ID) == secret.Expose() {
		return nil, patUnavailable
	}
	scopes := make([]string, 0, len(resolved.Scopes))
	for _, scope := range resolved.Scopes {
		if !mcpoauth.ValidScopeToken(scope) {
			return nil, patUnavailable
		}
		if !slices.Contains(scopes, scope) {
			scopes = append(scopes, scope)
		}
	}
	return &acceptedGrant[U]{user: resolved.User, grant: McpGrant{
		ID: resolved.ID, Scopes: scopes, UserID: (*resolved.User).AuthIdentifier(), personal: true,
	}}, ""
}

func (u *userService[U]) allowedUser(ctx context.Context, user *U) (bool, error) {
	if user == nil {
		return false, nil
	}
	if u.canUse == nil {
		return true, nil
	}
	return u.canUse(ctx, user)
}

func (u *userService[U]) recordUse(ctx context.Context, accepted *acceptedGrant[U]) (bool, error) {
	if accepted.token == nil {
		return true, nil
	}
	return u.base.store.touchAccess(ctx, *accepted.token, date.Now(ctx))
}

func (s *service) unauthorized(scopes []string, invalid bool) *web.Response {
	if len(scopes) == 0 {
		scopes = s.store.config.Scopes[:1]
	}
	code, description := "unauthorized", s.store.config.UnauthorizedMessage
	var bearer *mcpoauth.BearerError
	if invalid {
		code = "invalid_token"
		headerDescription := strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, description)
		bearer = &mcpoauth.BearerError{Code: code, Description: headerDescription}
	}
	header, err := mcpoauth.UnauthorizedChallenge(s.urls.ResourceMetadata, scopes, bearer)
	if err != nil {
		return authUnavailable(storeUnavailable).json()
	}
	return fail(401, code, description).json().WithHeader("WWW-Authenticate", header)
}

func authUnavailable(description string) *failure {
	f := fail(503, "temporarily_unavailable", description)
	f.retryAfter = 5
	return f
}

func guardUnavailable(description string) error {
	return &web.Error{Status: 503, Message: description, Header: http.Header{
		"Retry-After": {"5"}, "Cache-Control": {"no-store"},
	}}
}

func checkOrigin(r *web.Request, issuer string, extra []string) (string, bool) {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return "", true
	}
	if len(values) != 1 || values[0] == "" {
		return "", false
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	switch {
	case port != "" && !(u.Scheme == "http" && port == "80" || u.Scheme == "https" && port == "443"):
		host = net.JoinHostPort(host, port)
	case strings.Contains(host, ":"):
		host = "[" + host + "]"
	}
	origin := values[0]
	return origin, origin == u.Scheme+"://"+host || slices.Contains(extra, origin)
}

func appendHeaderFields(header http.Header, name string, fields ...string) {
	existing := strings.Join(header.Values(name), ", ")
	values := strings.Split(existing, ",")
	for _, field := range fields {
		if slices.ContainsFunc(values, func(value string) bool {
			return strings.EqualFold(strings.TrimSpace(value), field)
		}) {
			continue
		}
		if existing != "" {
			existing += ", "
		}
		existing += field
	}
	header.Set(name, existing)
}

func preflight(origin string, allowed bool) *web.Response {
	const methods = "GET, POST, DELETE, OPTIONS"
	res := web.NoContent().WithHeader("Allow", methods).WithHeader("Vary", "Origin")
	if allowed && origin != "" {
		res.WithHeader("Access-Control-Allow-Origin", origin).
			WithHeader("Access-Control-Allow-Methods", methods).
			WithHeader("Access-Control-Allow-Headers", "authorization, content-type, mcp-protocol-version, mcp-session-id, last-event-id").
			WithHeader("Access-Control-Max-Age", "600")
	}
	return res
}

func preserveBody(r *web.Request) ([]byte, int) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, 0
	}
	limit := r.Limits().Body
	if limit >= 0 && r.ContentLength > limit {
		return nil, 413
	}
	var reader io.Reader = r.Body
	if limit >= 0 && limit < 1<<63-1 {
		reader = io.LimitReader(reader, limit+1)
	}
	raw, err := io.ReadAll(reader)
	if err != nil {
		if typed, ok := err.(*web.Error); ok {
			return nil, typed.Status
		}
		return nil, 400
	}
	if limit >= 0 && int64(len(raw)) > limit {
		return nil, 413
	}
	r.Body = struct {
		io.Reader
		io.Closer
	}{bytes.NewReader(raw), r.Body}
	return raw, 0
}
