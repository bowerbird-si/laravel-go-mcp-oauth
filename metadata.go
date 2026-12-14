package mcpoauth

import "strings"

// URLs contains the endpoint and discovery URLs derived from application configuration.
type URLs struct {
	// Issuer is the base URL without trailing slashes.
	Issuer string
	// Resource identifies the protected MCP endpoint.
	Resource string
	// ResourceMetadata is the RFC 9728 metadata URL.
	ResourceMetadata string
	// Authorize is the authorization endpoint.
	Authorize string
	// Token is the token endpoint.
	Token string
	// Register is the dynamic client registration endpoint when enabled.
	Register string
	// Revoke is the revocation endpoint.
	Revoke string
}

// NewURLs builds endpoints from the validated issuer, resource path, and route prefix.
func NewURLs(issuer, resourcePath, routePrefix string) URLs {
	issuer = strings.TrimRight(issuer, "/")
	resource := issuer
	if resourcePath != "" && !strings.HasPrefix(resourcePath, "/") {
		resource += "/"
	}
	resource += resourcePath
	endpoints := issuer
	if prefix := strings.Trim(routePrefix, "/"); prefix != "" {
		endpoints += "/" + prefix
	}
	return URLs{
		Issuer: issuer, Resource: resource, ResourceMetadata: insertWellKnown(resource),
		Authorize: endpoints + "/authorize", Token: endpoints + "/token",
		Register: endpoints + "/register", Revoke: endpoints + "/revoke",
	}
}

func insertWellKnown(resource string) string {
	insertion := len(resource)
	if scheme := strings.Index(resource, "://"); scheme >= 0 {
		start := scheme + 3
		if end := strings.IndexAny(resource[start:], "/?"); end >= 0 {
			insertion = start + end
		}
	}
	suffix := resource[insertion:]
	if suffix == "/" {
		suffix = ""
	}
	return resource[:insertion] + "/.well-known/oauth-protected-resource" + suffix
}

// ProtectedResourceMetadata builds the RFC 9728 discovery document for the resource and scopes.
func ProtectedResourceMetadata(urls URLs, scopes []string) ProtectedResourceDocument {
	return ProtectedResourceDocument{
		Resource: urls.Resource, AuthorizationServers: []string{urls.Issuer},
		ScopesSupported: supportedScopes(scopes), BearerMethodsSupported: []string{"header"},
	}
}

// ProtectedResourceDocument is the JSON representation of RFC 9728 resource metadata.
type ProtectedResourceDocument struct {
	// Resource is the protected MCP resource identifier.
	Resource string `json:"resource"`
	// AuthorizationServers lists issuers that can authorize access to the resource.
	AuthorizationServers []string `json:"authorization_servers"`
	// ScopesSupported lists the advertised OAuth scopes.
	ScopesSupported []string `json:"scopes_supported"`
	// BearerMethodsSupported lists the supported bearer token presentation methods.
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// AuthorizationServerMetadata builds the RFC 8414 discovery document, advertising registration only when enabled.
func AuthorizationServerMetadata(urls URLs, scopes []string, dcr, cimd bool) AuthorizationServerDocument {
	metadata := AuthorizationServerDocument{
		Issuer: urls.Issuer, AuthorizationEndpoint: urls.Authorize,
		TokenEndpoint: urls.Token, RevocationEndpoint: urls.Revoke,
		ResponseTypesSupported: []string{"code"}, GrantTypesSupported: []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported: []string{"S256"}, TokenEndpointAuthMethodsSupported: []string{"none"},
		ClientIDMetadataDocumentSupported: cimd, AuthorizationResponseISSParameterSupported: true,
		ScopesSupported: supportedScopes(scopes),
	}
	if dcr {
		metadata.RegistrationEndpoint = urls.Register
	}
	return metadata
}

// AuthorizationServerDocument is the JSON representation of RFC 8414 server metadata.
type AuthorizationServerDocument struct {
	// Issuer identifies the authorization server.
	Issuer string `json:"issuer"`
	// AuthorizationEndpoint is the authorization URL.
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	// TokenEndpoint is the token exchange URL.
	TokenEndpoint string `json:"token_endpoint"`
	// RegistrationEndpoint is the optional dynamic registration URL.
	RegistrationEndpoint string `json:"registration_endpoint,omitempty"`
	// RevocationEndpoint is the token revocation URL.
	RevocationEndpoint string `json:"revocation_endpoint"`
	// ResponseTypesSupported lists the accepted authorization response types.
	ResponseTypesSupported []string `json:"response_types_supported"`
	// GrantTypesSupported lists the accepted OAuth grant types.
	GrantTypesSupported []string `json:"grant_types_supported"`
	// CodeChallengeMethodsSupported lists the supported PKCE methods.
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	// TokenEndpointAuthMethodsSupported lists the supported token endpoint client authentication methods.
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	// ClientIDMetadataDocumentSupported reports whether CIMD is enabled.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported"`
	// AuthorizationResponseISSParameterSupported reports whether authorization responses include the issuer.
	AuthorizationResponseISSParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
	// ScopesSupported lists the advertised OAuth scopes.
	ScopesSupported []string `json:"scopes_supported"`
}

func supportedScopes(scopes []string) []string {
	result := make([]string, 0, len(scopes)+1)
	for _, scope := range scopes {
		if scope != OfflineAccess {
			result = append(result, scope)
		}
	}
	return append(result, OfflineAccess)
}
