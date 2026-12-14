package mcpoauth

import "slices"

// Registration holds accepted dynamic registration metadata for a public client.
type Registration struct {
	// ClientName is the cleaned, self-asserted name, if supplied.
	ClientName *string
	// RedirectURIs holds callbacks in request order.
	RedirectURIs []string
	// GrantTypes holds accepted grants, defaulting to authorization_code.
	GrantTypes []string
	// ResponseTypes holds accepted responses, defaulting to code.
	ResponseTypes []string
	// ClientURI is an optional HTTPS link about the client.
	ClientURI *string
	// LogoURI is an optional HTTPS logo link.
	LogoURI *string
	// Scope is an optional advertised scope string.
	Scope *string
	// ApplicationType is an optional client-supplied application type.
	ApplicationType *string
}

// ParseRegistration parses RFC 7591 metadata for a public authorization code client.
// Requests for a particular token endpoint authentication method are ignored.
func ParseRegistration(data []byte) (Registration, error) {
	fields, ok := jsonObject(data)
	if !ok {
		return Registration{}, &DCRError{ErrInvalidClientMetadata, "The registration must be a JSON object."}
	}
	redirects, ok := redirectList(fields["redirect_uris"], 10)
	if !ok {
		return Registration{}, &DCRError{ErrInvalidRedirectURIs, "redirect_uris must contain between 1 and 10 permitted URIs."}
	}
	grants, ok := registrationTypes(fields, "grant_types", "authorization_code", "refresh_token")
	if !ok {
		return Registration{}, &DCRError{ErrInvalidClientMetadata, "grant_types may contain only authorization_code and refresh_token."}
	}
	responses, ok := registrationTypes(fields, "response_types", "code")
	if !ok {
		return Registration{}, &DCRError{ErrInvalidClientMetadata, "response_types may contain only code."}
	}
	return Registration{
		ClientName: clientName(fields["client_name"]), RedirectURIs: redirects,
		GrantTypes: grants, ResponseTypes: responses,
		ClientURI: httpsLink(fields["client_uri"]), LogoURI: httpsLink(fields["logo_uri"]),
		Scope: optionalString(fields["scope"]), ApplicationType: optionalString(fields["application_type"]),
	}, nil
}

func registrationTypes(fields map[string]any, field string, allowed ...string) ([]string, bool) {
	value, present := fields[field]
	if !present {
		return []string{allowed[0]}, true
	}
	array, ok := value.([]any)
	if !ok {
		return nil, false
	}
	list := make([]string, len(array))
	for i, entry := range array {
		item, ok := entry.(string)
		if !ok || !slices.Contains(allowed, item) {
			return nil, false
		}
		list[i] = item
	}
	return list, true
}

// Response builds the HTTP 201 response for the issued client ID and Unix timestamp.
func (r Registration) Response(clientID string, issuedAt int64) map[string]any {
	body := map[string]any{
		"client_id": clientID, "client_id_issued_at": issuedAt,
		"redirect_uris": r.RedirectURIs, "grant_types": r.GrantTypes,
		"response_types": r.ResponseTypes, "token_endpoint_auth_method": "none",
	}
	for key, value := range map[string]*string{
		"client_name": r.ClientName, "client_uri": r.ClientURI, "logo_uri": r.LogoURI,
		"scope": r.Scope, "application_type": r.ApplicationType,
	} {
		if value != nil {
			body[key] = *value
		}
	}
	return body
}
