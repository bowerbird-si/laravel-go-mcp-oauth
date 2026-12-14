package mcpoauth

import "strings"

// CheckResource verifies an optional RFC 8707 resource indicator against the configured MCP endpoint.
// Scheme and host are case-insensitive, default ports are equivalent to omission, and trailing path slashes are ignored.
func CheckResource(sent *string, configured string) error {
	if sent == nil {
		return nil
	}
	a, okA := parseURI(*sent)
	b, okB := parseURI(configured)
	if !okA || !okB || !strings.EqualFold(a.scheme, b.scheme) ||
		!strings.EqualFold(a.host, b.host) || !validWebHost(a.host) || !validWebHost(b.host) {
		return ErrInvalidResource
	}

	var defaultPort uint64
	switch strings.ToLower(a.scheme) {
	case "https":
		defaultPort = 443
	case "http":
		defaultPort = 80
	default:
		return ErrInvalidResource
	}
	if nondefaultPort(a.port, defaultPort) != nondefaultPort(b.port, defaultPort) ||
		strings.TrimRight(a.path, "/") != strings.TrimRight(b.path, "/") ||
		a.query != b.query || a.hasQuery != b.hasQuery {
		return ErrInvalidResource
	}
	return nil
}

func nondefaultPort(raw string, defaultPort uint64) string {
	if port, ok := parsePort(raw); ok && port == defaultPort {
		return ""
	}
	return raw
}
