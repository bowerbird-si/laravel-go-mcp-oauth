package mcpoauth

import (
	"encoding/json"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxDocumentBytes is the largest accepted client ID metadata document.
const MaxDocumentBytes = 10 * 1024

// ClientDocument holds validated public client metadata.
type ClientDocument struct {
	// ClientID is the exact document URL.
	ClientID string
	// ClientName is the cleaned, self-asserted name, if supplied.
	ClientName *string
	// RedirectURIs holds the callbacks in document order.
	RedirectURIs []string
	// ClientURI is an optional HTTPS link about the client.
	ClientURI *string
	// LogoURI is an optional HTTPS logo link.
	LogoURI *string
}

// IsDocumentURL checks the shape of an HTTPS client metadata URL before network policy is applied.
func IsDocumentURL(raw string) bool {
	if len(raw) > 512 || strings.ContainsAny(raw, "?#") {
		return false
	}
	u, ok := parseHTTPSURL(raw)
	return ok && httpsDefaultPort(u) && nonRootPath(u.EscapedPath())
}

// ParseClientDocument validates bounded JSON, the exact client ID, and the registered callbacks.
func ParseClientDocument(rawURL string, data []byte) (ClientDocument, error) {
	if !IsDocumentURL(rawURL) {
		return ClientDocument{}, ErrInvalidDocumentURL
	}
	if len(data) > MaxDocumentBytes {
		return ClientDocument{}, ErrDocumentTooLarge
	}
	fields, ok := jsonObject(data)
	if !ok {
		return ClientDocument{}, ErrInvalidDocumentJSON
	}
	if fields["client_id"] != rawURL {
		return ClientDocument{}, ErrClientIDMismatch
	}
	if method, present := fields["token_endpoint_auth_method"]; present && method != "none" {
		return ClientDocument{}, ErrUnsupportedAuthMethod
	}
	redirects, ok := redirectList(fields["redirect_uris"], 20)
	if !ok {
		return ClientDocument{}, ErrInvalidRedirectURIs
	}
	return ClientDocument{
		ClientID: rawURL, ClientName: clientName(fields["client_name"]), RedirectURIs: redirects,
		ClientURI: httpsLink(fields["client_uri"]), LogoURI: httpsLink(fields["logo_uri"]),
	}, nil
}

func parseHTTPSURL(raw string) (*url.URL, bool) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || !asciiEqualFold(scheme, "https") || !utf8.ValidString(raw) ||
		strings.IndexFunc(raw, func(r rune) bool {
			return r == '\\' || unicode.IsControl(r) || unicode.IsSpace(r)
		}) >= 0 {
		return nil, false
	}
	authority := rest
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		authority = rest[:end]
	}
	host, _, ok := parseAuthority(authority)
	if !ok || !validWebHost(host) {
		return nil, false
	}
	parsed, err := url.Parse(raw)
	return parsed, err == nil
}

func httpsDefaultPort(u *url.URL) bool {
	port := u.Port()
	return port == "" || nondefaultPort(port, 443) == ""
}

func nonRootPath(path string) bool {
	if path == "" {
		return false
	}
	// Determine whether browser dot-segment removal would reduce the path to the root.
	segments := strings.Split(strings.TrimPrefix(path, "/"), "/")
	normalized := segments[:0]
	for i, segment := range segments {
		switch dotSegment(segment) {
		case 1, 2:
			if dotSegment(segment) == 2 && len(normalized) > 0 {
				normalized = normalized[:len(normalized)-1]
			}
			if i == len(segments)-1 {
				normalized = append(normalized, "")
			}
		default:
			normalized = append(normalized, segment)
		}
	}
	return len(normalized) > 1 || len(normalized) == 1 && normalized[0] != ""
}

func jsonObject(data []byte) (map[string]any, bool) {
	var fields map[string]any
	if !utf8.Valid(data) || json.Unmarshal(data, &fields) != nil || fields == nil || !pairedSurrogates(data) {
		return nil, false
	}
	return fields, true
}

// encoding/json replaces lone UTF-16 surrogates with U+FFFD. Metadata must preserve exact strings.
func pairedSurrogates(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if data[i] != 'u' {
			continue
		}
		first, _ := hexNibble(data[i+1])
		second, _ := hexNibble(data[i+2])
		if first == 0xd && second >= 8 {
			if second >= 12 || i+10 >= len(data) || data[i+5] != '\\' || data[i+6] != 'u' ||
				data[i+7]|32 != 'd' || data[i+8]|32 < 'c' || data[i+8]|32 > 'f' {
				return false
			}
			i += 5
		}
		i += 4
	}
	return true
}

func optionalString(value any) *string {
	if s, ok := value.(string); ok {
		return &s
	}
	return nil
}

func clientName(value any) *string {
	if s, ok := value.(string); ok {
		if cleaned := CleanName(s); cleaned != "" {
			return &cleaned
		}
	}
	return nil
}

func httpsLink(value any) *string {
	if s, ok := value.(string); ok && len(s) <= 512 {
		if _, ok := parseHTTPSURL(s); ok {
			return &s
		}
	}
	return nil
}

func redirectList(value any, limit int) ([]string, bool) {
	array, ok := value.([]any)
	if !ok || len(array) == 0 || len(array) > limit {
		return nil, false
	}
	redirects := make([]string, len(array))
	for i, entry := range array {
		callback, ok := entry.(string)
		if !ok || ValidateRedirectURI(callback) != nil {
			return nil, false
		}
		redirects[i] = callback
	}
	return redirects, true
}
