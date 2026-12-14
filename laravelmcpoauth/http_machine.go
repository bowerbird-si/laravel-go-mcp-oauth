package laravelmcpoauth

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-mcp-oauth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

func (s *service) machineRoutes(route *routing.Router, _ *config.Config) {
	cfg := s.store.config
	resource := func(_ *web.Request) *web.Response {
		return metadataResponse(mcpoauth.ProtectedResourceMetadata(s.urls, cfg.Scopes))
	}
	route.Get(resourceMetadataPath, resource)
	suffix := resourceMetadataPath + cfg.ResourcePath
	route.Get(suffix, resource)
	qualified, _ := url.Parse(s.urls.ResourceMetadata)
	if qualified.Path != suffix && qualified.Path != resourceMetadataPath {
		route.Get(qualified.EscapedPath(), resource)
	}
	const authorizationMetadata = "/.well-known/oauth-authorization-server"
	metadata := func(_ *web.Request) *web.Response {
		return metadataResponse(mcpoauth.AuthorizationServerMetadata(s.urls, cfg.Scopes, cfg.DynamicRegistration, cfg.ClientMetadataDocuments))
	}
	route.Get(authorizationMetadata, metadata)
	if path := s.issuerPath(); path != "" {
		route.Get(authorizationMetadata+path, metadata)
	}
	post := func(suffix string, handler web.Handler) {
		route.Post(s.endpointPath(suffix), handler).Middleware(terminal(handler)).
			Limits(web.Limits{Body: maxInputBytes, Uploads: maxInputBytes})
	}
	if cfg.DynamicRegistration {
		post("/register", s.register)
	}
	post("/token", s.token)
	post("/revoke", s.revokeGrant)
}

func metadataResponse(data any) *web.Response {
	return web.JSON(data).WithHeader("Cache-Control", "public, max-age=300").
		WithHeader("Access-Control-Allow-Origin", "*")
}

func (s *service) register(r *web.Request) *web.Response {
	cfg := s.store.config
	if f := s.limit(r, "register", r.IP(), cfg.RegistrationsPerHour, time.Hour); f != nil {
		return f.json()
	}
	payload, f := body(r, "application/json")
	if f != nil {
		return f.json()
	}
	registration, err := mcpoauth.ParseRegistration(payload)
	if err != nil {
		if dcrError, ok := errors.AsType[*mcpoauth.DCRError](err); ok {
			return fail(400, dcrError.Code(), dcrError.Description()).json()
		}
		return invalidRequest("The registration document is invalid.").json()
	}
	id, now := mcpoauth.GenerateClientID(cfg.ClientIDPrefix), date.Now(r)
	_, err = s.store.insertDCRClient(r, ClientMetadata{
		ClientID: id, Name: registration.ClientName, ClientURI: registration.ClientURI,
		LogoURI: registration.LogoURI, RedirectURIs: registration.RedirectURIs, Family: "other",
	}, now)
	if err != nil {
		return unavailable().json()
	}
	return machineJSON(201, registration.Response(id, now.Unix()))
}

func (s *service) token(r *web.Request) *web.Response {
	if f := s.limit(r, "token", r.IP(), s.store.config.TokensPerMinute, time.Minute); f != nil {
		return f.json()
	}
	input, f := form(r)
	if f != nil {
		return f.json()
	}
	id := input["client_id"]
	if !mcpoauth.ValidClientID(id) || len(r.Header.Values("Authorization")) != 0 ||
		input.optional("client_secret") != nil || input.optional("client_assertion") != nil {
		return invalidClient().json()
	}
	var result issuedTokens
	switch input["grant_type"] {
	case "authorization_code":
		result, f = s.exchangeCode(r, id, input)
	case "refresh_token":
		result, f = s.exchangeRefresh(r, id, input)
	default:
		if input.optional("grant_type") == nil {
			return invalidRequest("grant_type is required.").json()
		}
		return fail(400, "unsupported_grant_type", "The grant type is not supported.").json()
	}
	if f != nil {
		return f.json()
	}
	return machineJSON(200, result.response(s.store.config.AccessTokenTTLSeconds))
}

func credential(input parameters, name string) (mcpoauth.Digest, *failure) {
	value := input.optional(name)
	if value == nil {
		return mcpoauth.Digest{}, invalidRequest("A credential parameter is required.")
	}
	if !mcpoauth.FitsToken(*value) {
		return mcpoauth.Digest{}, invalidGrant()
	}
	return mcpoauth.DigestToken(*value), nil
}

func (s *service) exchangeCode(r *web.Request, id string, input parameters) (issuedTokens, *failure) {
	var issued issuedTokens
	digest, f := credential(input, "code")
	if f != nil {
		return issued, f
	}
	verifier, hasVerifier := input["code_verifier"]
	verifierOK := hasVerifier && len(verifier) <= 128
	client, err := s.store.findClient(r, id)
	if err != nil {
		return issued, unavailable()
	}
	now := date.Now(r)
	rejected := invalidGrant()
	ok, err := s.store.exchangeCode(r, digest, now, func(code codeRecord, grant Grant) *tokenPair {
		rejected = invalidGrant()
		a := code.authorization
		if client == nil || grant.ClientID != client.ID || input["redirect_uri"] != a.RedirectURI ||
			!verifierOK || !mcpoauth.VerifyPKCE(verifier, a.CodeChallenge) || !mcpoauth.SameScopeSet(a.Scopes, grant.Scopes) {
			return nil
		}
		if mcpoauth.CheckResource(input.optional("resource"), s.urls.Resource) != nil ||
			mcpoauth.CheckResource(a.Resource, s.urls.Resource) != nil {
			rejected = invalidTarget()
			return nil
		}
		var pair tokenPair
		pair, issued = newPair(s.store.config, grant.Scopes, now)
		return &pair
	})
	switch {
	case err != nil:
		return issuedTokens{}, unavailable()
	case client == nil:
		return issuedTokens{}, invalidClient()
	case !ok:
		return issuedTokens{}, rejected
	default:
		return issued, nil
	}
}

func (s *service) exchangeRefresh(r *web.Request, id string, input parameters) (issuedTokens, *failure) {
	var issued issuedTokens
	digest, f := credential(input, "refresh_token")
	if f != nil {
		return issued, f
	}
	client, err := s.store.findClient(r, id)
	if err != nil {
		return issued, unavailable()
	}
	if client == nil {
		return issued, invalidClient()
	}
	if mcpoauth.CheckResource(input.optional("resource"), s.urls.Resource) != nil {
		return issued, invalidTarget()
	}
	observed, err := s.store.findToken(r, "refresh_hash", digest)
	if err != nil {
		return issued, unavailable()
	}
	if observed == nil {
		return issued, invalidGrant()
	}
	now := date.Now(r)
	rejected := invalidGrant()
	ok, err := s.store.rotateRefresh(r, *observed, now, func(grant Grant) *tokenPair {
		rejected = invalidGrant()
		if grant.ClientID != client.ID {
			return nil
		}
		if scope := input.optional("scope"); scope != nil && *scope != "" {
			narrowed, err := mcpoauth.NarrowScopes(scope, grant.Scopes)
			if err != nil {
				rejected = invalidScope()
				return nil
			}
			if !mcpoauth.SameScopeSet(narrowed, grant.Scopes) {
				rejected = fail(400, "invalid_scope", "This server issues the grant's full scopes.")
				return nil
			}
		}
		var pair tokenPair
		pair, issued = newPair(s.store.config, grant.Scopes, now)
		return &pair
	})
	if err != nil {
		return issuedTokens{}, unavailable()
	}
	if !ok {
		return issuedTokens{}, rejected
	}
	return issued, nil
}

type issuedTokens struct {
	access, refresh mcpoauth.Secret
	scope           string
}

func (i issuedTokens) response(ttl int) map[string]any {
	reply := map[string]any{
		"access_token": i.access.Expose(), "token_type": "Bearer", "expires_in": ttl, "scope": i.scope,
	}
	if i.refresh.Expose() != "" {
		reply["refresh_token"] = i.refresh.Expose()
	}
	return reply
}

func newPair(cfg Config, scopes []string, now time.Time) (tokenPair, issuedTokens) {
	access := mcpoauth.GenerateToken(cfg.TokenPrefix, mcpoauth.TokenAccess)
	pair := tokenPair{
		accessHash:      mcpoauth.DigestToken(access.Expose()),
		accessExpiresAt: now.Add(time.Duration(cfg.AccessTokenTTLSeconds) * time.Second),
	}
	issued := issuedTokens{access: access, scope: mcpoauth.JoinScopes(scopes)}
	if slices.Contains(scopes, mcpoauth.OfflineAccess) {
		issued.refresh = mcpoauth.GenerateToken(cfg.TokenPrefix, mcpoauth.TokenRefresh)
		hash := mcpoauth.DigestToken(issued.refresh.Expose())
		expires := now.Add(time.Duration(cfg.RefreshTokenDays) * 24 * time.Hour)
		pair.refreshHash, pair.refreshExpiresAt = &hash, &expires
	}
	return pair, issued
}

func (s *service) revokeGrant(r *web.Request) *web.Response {
	if f := s.limit(r, "revoke", r.IP(), s.store.config.TokensPerMinute, time.Minute); f != nil {
		return f.json()
	}
	input, f := form(r)
	if f != nil {
		return f.json()
	}
	id := input["client_id"]
	if strings.TrimSpace(id) == "" {
		return invalidRequest("client_id is required.").json()
	}
	token := input.optional("token")
	if token == nil {
		return invalidRequest("token is required.").json()
	}
	if !mcpoauth.FitsToken(*token) {
		return invalidRequest("The token is empty or too long.").json()
	}
	if mcpoauth.ValidClientID(id) {
		client, err := s.store.findClient(r, id)
		if err != nil {
			return unavailable().json()
		}
		if client != nil {
			err = s.store.revokeLiveTokenGrant(r, mcpoauth.DigestToken(*token), client.ID, date.Now(r))
			if err != nil {
				return unavailable().json()
			}
		}
	}
	return machineJSON(200, map[string]any{})
}
