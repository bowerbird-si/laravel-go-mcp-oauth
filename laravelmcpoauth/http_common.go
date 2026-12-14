package laravelmcpoauth

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/rate"
	"go.laravel.com/web"
)

const (
	maxInputBytes        = 16 * 1024
	formType             = "application/x-www-form-urlencoded"
	resourceMetadataPath = "/.well-known/oauth-protected-resource"
)

type failure struct {
	status            int
	code, description string
	retryAfter        int64
}

func fail(status int, code, description string) *failure {
	return &failure{status: status, code: code, description: description}
}

func invalidRequest(description string) *failure { return fail(400, "invalid_request", description) }
func invalidClient() *failure                    { return fail(401, "invalid_client", "The client is not registered.") }
func invalidGrant() *failure {
	return fail(400, "invalid_grant", "The credential is invalid or no longer available.")
}
func invalidTarget() *failure {
	return fail(400, "invalid_target", "The resource does not match this server.")
}
func invalidScope() *failure { return fail(400, "invalid_scope", "The requested scope is invalid.") }

func unavailable() *failure {
	f := fail(503, "temporarily_unavailable", "The authorization service is temporarily unavailable.")
	f.retryAfter = 5
	return f
}

func (f *failure) headers(res *web.Response) *web.Response {
	if f.retryAfter != 0 {
		res.WithHeader("Retry-After", strconv.FormatInt(f.retryAfter, 10))
	}
	return res
}

func (f *failure) json() *web.Response {
	return f.headers(machineJSON(f.status, mcpoauth.ErrorBody(f.code, f.description)))
}

func (f *failure) problem() *web.Response {
	return f.headers(approvalHeaders(web.View("mcp-oauth::problem", mcpoauth.ErrorBody(f.code, f.description)).WithStatus(f.status)))
}

func machineJSON(status int, data any) *web.Response {
	return web.JSON(data).WithStatus(status).WithHeader("Cache-Control", "no-store")
}

func privateRedirect(location string) *web.Response {
	return web.Redirect(location).WithStatus(303).WithHeader("Cache-Control", "private, no-store")
}

func approvalHeaders(res *web.Response) *web.Response {
	return res.WithHeader("Cache-Control", "private, no-store").
		WithHeader("Content-Security-Policy", "frame-ancestors 'none'").
		WithHeader("X-Frame-Options", "DENY").
		WithHeader("Referrer-Policy", "same-origin")
}

type parameters map[string]string

func (p parameters) optional(name string) *string {
	if value, ok := p[name]; ok {
		return &value
	}
	return nil
}

func parseParameters(raw string) (parameters, *failure) {
	if len(raw) > maxInputBytes {
		return nil, invalidRequest("The request parameters are too large.")
	}
	parsed, err := url.ParseQuery(raw)
	if err != nil {
		return nil, invalidRequest("The request parameters could not be read.")
	}
	params := make(parameters, len(parsed))
	for key, values := range parsed {
		if len(values) != 1 {
			return nil, invalidRequest("A parameter appeared more than once.")
		}
		if !utf8.ValidString(key) || !utf8.ValidString(values[0]) {
			return nil, invalidRequest("The request parameters could not be read.")
		}
		params[key] = values[0]
	}
	return params, nil
}

func body(r *web.Request, mediaType string) ([]byte, *failure) {
	values := r.Header.Values("Content-Type")
	if len(values) != 1 {
		return nil, invalidRequest("The request has an unsupported content type.")
	}
	kind, _, _ := strings.Cut(values[0], ";")
	if !strings.EqualFold(strings.TrimSpace(kind), mediaType) {
		return nil, invalidRequest("The request has an unsupported content type.")
	}
	if r.ContentLength > maxInputBytes {
		return nil, invalidRequest("The request body could not be read.")
	}
	if r.Body == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxInputBytes+1))
	if err != nil || len(data) > maxInputBytes {
		return nil, invalidRequest("The request body could not be read.")
	}
	return data, nil
}

func form(r *web.Request) (parameters, *failure) {
	data, f := body(r, formType)
	if f != nil {
		return nil, f
	}
	return parseParameters(string(data))
}

func (s *service) limit(r *web.Request, action, key string, maximum int, period time.Duration) *failure {
	limited := func(wait time.Duration) *failure {
		f := fail(http.StatusTooManyRequests, "temporarily_unavailable", "Too many requests. Try again shortly.")
		f.retryAfter = max(1, int64((wait+time.Second-1)/time.Second))
		return f
	}
	if maximum == 0 {
		return limited(period)
	}
	cacheKey := "mcp-oauth:" + s.store.config.TablePrefix + ":" + action + ":" + mcpoauth.DigestToken(key).Hex()
	_, err := rate.Attempt(r, cacheKey, rate.Per(maximum, period))
	if err == nil {
		return nil
	}
	if excess, ok := errors.AsType[*rate.TooManyAttemptsError](err); ok {
		return limited(excess.RetryAfter)
	}
	return unavailable()
}

// terminal bypasses the router's general-purpose parsing so OAuth endpoints
// can validate the original form and JSON input and return OAuth errors.
func (s *service) issuerPath() string {
	issuer, _ := url.Parse(s.urls.Issuer) // APP_URL is validated at boot.
	return strings.TrimRight(issuer.EscapedPath(), "/")
}

func (s *service) endpointPath(suffix string) string {
	return s.issuerPath() + s.store.config.RoutePrefix + suffix
}

func terminal(handler web.Handler) web.Middleware {
	return web.MiddlewareFunc(func(r *web.Request, _ web.Next) *web.Response { return handler(r) })
}
