package mcpoauth

import "errors"

var (
	// ErrRedirectURITooLong indicates a callback longer than 1024 bytes.
	ErrRedirectURITooLong = errors.New("the redirect URI is too long")
	// ErrRedirectURIMalformed indicates an invalid or ambiguous callback.
	ErrRedirectURIMalformed = errors.New("the redirect URI is malformed")
	// ErrRedirectURIScheme indicates an unsupported callback scheme or non-loopback HTTP.
	ErrRedirectURIScheme = errors.New("the redirect URI must use HTTPS, loopback HTTP, or a private-use scheme")
	// ErrRedirectURIReservedParam indicates a callback query contains a response parameter.
	ErrRedirectURIReservedParam = errors.New("the redirect URI query contains an authorization response parameter")
	// ErrInvalidDocumentURL indicates a client ID fails the document URL rules.
	ErrInvalidDocumentURL = errors.New("client_id must be an HTTPS metadata document URL on port 443")
	// ErrDocumentTooLarge indicates a metadata document exceeds MaxDocumentBytes.
	ErrDocumentTooLarge = errors.New("the client metadata document exceeds 10 KB")
	// ErrInvalidDocumentJSON indicates malformed or non-object metadata JSON.
	ErrInvalidDocumentJSON = errors.New("the client metadata document must be a JSON object")
	// ErrClientIDMismatch indicates a document does not declare its exact URL as its client ID.
	ErrClientIDMismatch = errors.New("client_id must exactly match the client metadata document URL")
	// ErrUnsupportedAuthMethod indicates a metadata document requests confidential authentication.
	ErrUnsupportedAuthMethod = errors.New("token_endpoint_auth_method must be none")
	// ErrInvalidRedirectURIs indicates a missing, invalid, or out-of-bounds callback list.
	ErrInvalidRedirectURIs = errors.New("invalid redirect_uris")
	// ErrInvalidClientMetadata indicates a malformed registration or unsupported metadata.
	ErrInvalidClientMetadata = errors.New("invalid client metadata")
	// ErrInvalidScopeSyntax indicates a malformed OAuth scope list.
	ErrInvalidScopeSyntax = errors.New("invalid scope syntax")
	// ErrScopeNotGranted indicates a scope outside the grant.
	ErrScopeNotGranted = errors.New("the requested scope was not granted")
	// ErrInvalidResource indicates a resource that does not match the configured endpoint.
	ErrInvalidResource = errors.New("the resource indicator does not identify this server")
	// ErrChallengeControlChar indicates a control character in a challenge attribute.
	ErrChallengeControlChar = errors.New("a bearer challenge attribute contains a control character")
	// ErrInvalidDigest indicates a value that does not encode a lowercase SHA-256 digest.
	ErrInvalidDigest = errors.New("invalid credential digest")
	// ErrFetchRefused indicates a destination outside the fetch policy.
	ErrFetchRefused = errors.New("client metadata URL or address refused")
	// ErrFetchTransient indicates a temporary fetch failure.
	ErrFetchTransient = errors.New("client metadata temporarily unavailable")
	// ErrFetchPermanent indicates an unsuitable HTTP response or document.
	ErrFetchPermanent = errors.New("client metadata could not be fetched as a JSON document")
)

// DCRError describes an RFC 7591 dynamic registration error.
type DCRError struct {
	cause       error
	description string
}

// Code returns the OAuth error code to send to the client.
func (e *DCRError) Code() string {
	if e.cause == ErrInvalidRedirectURIs {
		return "invalid_redirect_uri"
	}
	return "invalid_client_metadata"
}

// Description returns the text for the OAuth error_description field.
func (e *DCRError) Description() string { return e.description }

// Error returns the error description.
func (e *DCRError) Error() string { return e.description }

// Unwrap returns the sentinel identifying the error category.
func (e *DCRError) Unwrap() error { return e.cause }
