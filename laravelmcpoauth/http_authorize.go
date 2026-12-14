package laravelmcpoauth

import (
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func (u *userService[U]) browserRoutes(route *routing.Router, _ *config.Config) {
	s := u.base
	path := s.store.config.RoutePrefix + "/authorize"
	route.Get(path, s.authorize).Middleware(terminal(s.authorize))
	loadAccount := web.MiddlewareFunc(func(r *web.Request, next web.Next) *web.Response {
		if auth.ID(r) != "" {
			return next(r)
		}
		return (auth.Session[U]{}).Handle(r, next)
	})
	route.Get(path+"/{pending}", u.show).Middleware(loadAccount, terminal(u.show))
	route.Post(path+"/{pending}", u.decide).Middleware(loadAccount, terminal(u.decide)).
		Limits(web.Limits{Body: maxInputBytes, Uploads: maxInputBytes})
	route.Get(path+"/{pending}/continue", s.resume).Middleware(loadAccount, auth.Authenticate{})
}

func (s *service) authorize(r *web.Request) *web.Response {
	cfg := s.store.config
	if f := s.limit(r, "authorize", r.IP(), cfg.AuthorizationsPerHour, time.Hour); f != nil {
		return f.problem()
	}
	input, f := parseParameters(r.URL.RawQuery)
	if f != nil {
		return f.problem()
	}
	id, redirect := input["client_id"], input["redirect_uri"]
	if !mcpoauth.ValidClientID(id) {
		return invalidRequest("A valid client_id is required.").problem()
	}
	if mcpoauth.ValidateRedirectURI(redirect) != nil {
		return invalidRequest("A valid redirect_uri is required.").problem()
	}
	state := input.optional("state")
	if state != nil && (len(*state) > 1024 || strings.ContainsFunc(*state, unicode.IsControl)) {
		return invalidRequest("state is invalid.").problem()
	}
	client, err := s.registry.Resolve(r, id)
	if err != nil {
		return unavailable().problem()
	}
	if client == nil {
		return invalidClient().problem()
	}
	if !client.matchesRedirect(redirect) {
		return invalidRequest("This callback is not registered for the client.").problem()
	}

	callback := callback{uri: redirect, state: state, issuer: s.urls.Issuer}
	authorization, f := s.authorizationData(input)
	if f != nil {
		return callback.failure(f)
	}
	now := date.Now(r)
	pendingID, err := s.store.insertPending(r, client.ID, authorization, state,
		now.Add(time.Duration(cfg.PendingTTLSeconds)*time.Second), now)
	if err != nil {
		return callback.failure(unavailable())
	}
	return privateRedirect(s.pendingURL(pendingID))
}

func (s *service) authorizationData(input parameters) (Authorization, *failure) {
	if input.optional("response_type") == nil {
		return Authorization{}, invalidRequest("response_type is required.")
	}
	if input["response_type"] != "code" {
		return Authorization{}, fail(400, "unsupported_response_type", "Only the code response type is supported.")
	}
	challenge := input["code_challenge"]
	if !mcpoauth.ValidCodeChallenge(challenge) || input["code_challenge_method"] != "S256" {
		return Authorization{}, invalidRequest("A valid S256 code challenge is required.")
	}
	if err := mcpoauth.CheckResource(input.optional("resource"), s.urls.Resource); err != nil {
		return Authorization{}, invalidTarget()
	}
	requested := input.optional("scope")
	if requested != nil && *requested == "" {
		requested = nil
	}
	if requested != nil {
		if _, err := mcpoauth.ParseScopes(*requested); err != nil {
			return Authorization{}, invalidScope()
		}
	}
	scopes := mcpoauth.GrantedScopes(requested, s.store.config.Scopes)
	if len(scopes) == 0 {
		return Authorization{}, invalidScope()
	}
	return Authorization{RedirectURI: input["redirect_uri"], CodeChallenge: challenge, Resource: &s.urls.Resource, Scopes: scopes}, nil
}

func (s *service) pendingURL(id string) string {
	return s.store.config.RoutePrefix + "/authorize/" + id
}

func expiredPending() *failure {
	return invalidRequest("This connection request has expired, was already decided, or no longer has a registered callback.")
}

func (s *service) pending(r *web.Request) (*Pending, *Client, *failure) {
	id := r.PathValue("pending")
	if len(id) > 64 || !mcpoauth.SafePrefix(id, "-_") {
		return nil, nil, expiredPending()
	}
	pending, client, err := s.store.livePending(r, id, date.Now(r))
	if err != nil {
		return nil, nil, unavailable()
	}
	if pending == nil {
		return nil, nil, expiredPending()
	}
	return pending, client, nil
}

func (u *userService[U]) show(r *web.Request) *web.Response {
	s := u.base
	pending, client, f := s.pending(r)
	if f != nil {
		return f.problem()
	}
	var account *UserDisplay
	available := false
	if user := auth.User[U](r); user != nil {
		available = true
		if u.canApprove != nil {
			var err error
			available, err = u.canApprove(r, user)
			if err != nil {
				return unavailable().problem()
			}
		}
		display := UserDisplay{Name: "Your account"}
		if u.display != nil {
			display = u.display(user)
		}
		account = &display
	}
	decideURL := s.pendingURL(pending.ID)
	view := ApprovalView{
		ServiceName: s.app.Name, App: s.displayClient(*client, pending.Authorization.RedirectURI),
		User: account, Available: available, Scopes: s.scopeLines(pending.Authorization.Scopes),
		SignInURL: decideURL + "/continue", RegisterURL: s.registerURL, DecideURL: decideURL,
		CSRFToken: r.Session().Token(),
	}
	return approvalHeaders(web.View("mcp-oauth::approve", view))
}

func (u *userService[U]) decide(r *web.Request) *web.Response {
	s := u.base
	cfg := s.store.config
	input, f := form(r)
	if f != nil {
		return f.problem()
	}
	decision := input["decision"]
	if decision != "approve" && decision != "deny" && decision != "switch" {
		return invalidRequest("Choose an approval decision.").problem()
	}
	pending, client, f := s.pending(r)
	if f != nil {
		return f.problem()
	}
	user := auth.User[U](r)
	if user != nil {
		if f := s.limit(r, "approval", (*user).AuthIdentifier(), cfg.ApprovalsPerHour, time.Hour); f != nil {
			return f.problem()
		}
	}
	if decision == "switch" {
		if err := auth.Logout(r); err != nil {
			return unavailable().problem()
		}
		return privateRedirect(s.pendingURL(pending.ID))
	}
	if decision == "approve" {
		if user == nil {
			return privateRedirect(s.pendingURL(pending.ID) + "/continue")
		}
		if u.canApprove != nil {
			ok, err := u.canApprove(r, user)
			if err != nil {
				return unavailable().problem()
			}
			if !ok {
				return fail(403, "access_denied", "This account cannot approve the connection.").problem()
			}
		}
	}
	now := date.Now(r)
	var approve *approval
	var code mcpoauth.Secret
	if decision == "approve" {
		code = mcpoauth.GenerateToken(cfg.TokenPrefix, mcpoauth.TokenCode)
		approve = &approval{
			user:     (*user).AuthIdentifier(),
			family:   mcpoauth.ClientFamily(client.ClientID, pending.Authorization.RedirectURI, s.registry.known),
			codeHash: mcpoauth.DigestToken(code.Expose()),
			expires:  now.Add(time.Duration(cfg.CodeTTLSeconds) * time.Second),
		}
	}
	result, err := s.store.decidePending(r, pending.ID, approve, now, s.onGrant)
	if err != nil {
		return unavailable().problem()
	}
	if result == nil {
		return expiredPending().problem()
	}
	callback := callback{uri: result.pending.Authorization.RedirectURI, state: result.pending.State, issuer: s.urls.Issuer}
	if result.grant != nil {
		return callback.finish(url.Values{"code": {code.Expose()}})
	}
	return callback.failure(fail(403, "access_denied", "The connection was declined."))
}

func (s *service) resume(r *web.Request) *web.Response {
	id := r.PathValue("pending")
	if len(id) > 64 || !mcpoauth.SafePrefix(id, "-_") {
		return expiredPending().problem()
	}
	return privateRedirect(s.pendingURL(id))
}

type callback struct {
	uri    string
	state  *string
	issuer string
}

func (c callback) failure(f *failure) *web.Response {
	return c.finish(url.Values{"error": {f.code}, "error_description": {f.description}})
}

func (c callback) finish(query url.Values) *web.Response {
	query.Set("iss", c.issuer)
	if c.state != nil {
		query.Set("state", *c.state)
	}
	join := "?"
	if strings.Contains(c.uri, "?") {
		join = "&"
	}
	return privateRedirect(c.uri+join+query.Encode()).WithHeader("Referrer-Policy", "no-referrer")
}
