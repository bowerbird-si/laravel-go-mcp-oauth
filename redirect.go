package mcpoauth

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const maxRedirectURILen = 1024

// ValidateRedirectURI checks whether a callback is permitted for a public client.
func ValidateRedirectURI(raw string) error {
	_, err := parseRedirect(raw)
	return err
}

// MatchRedirectURI compares validated callback strings, allowing only an HTTP loopback port to vary.
func MatchRedirectURI(registered, requested string) bool {
	a, errA := parseRedirect(registered)
	b, errB := parseRedirect(requested)
	return errA == nil && errB == nil && (registered == requested ||
		a.loopback() && b.loopback() && a.scheme == b.scheme && a.host == b.host &&
			a.path == b.path && a.query == b.query && a.hasQuery == b.hasQuery)
}

// IsLoopbackRedirectURI reports whether raw is an allowed HTTP loopback callback.
func IsLoopbackRedirectURI(raw string) bool {
	uri, err := parseRedirect(raw)
	return err == nil && uri.loopback()
}

// IsLocalCallback reports whether a callback targets loopback or uses a native application scheme.
func IsLocalCallback(raw string) bool {
	uri, ok := parseURI(raw)
	return ok && (!strings.EqualFold(uri.scheme, "https") || isLoopbackHost(uri.host))
}

// DisplayHost returns the approval page label for a validated URI, or an empty string on failure.
func DisplayHost(raw string) string {
	uri, err := parseRedirect(raw)
	if err != nil {
		return ""
	}
	scheme, host := strings.ToLower(uri.scheme), strings.ToLower(uri.host)
	switch {
	case uri.loopback():
		return "this computer"
	case scheme == "https":
		return host
	case host == "":
		return scheme + ":"
	default:
		return scheme + "://" + host
	}
}

func parseRedirect(raw string) (uri, error) {
	if len(raw) > maxRedirectURILen {
		return uri{}, ErrRedirectURITooLong
	}
	parsed, ok := parseURI(raw)
	if !ok {
		return uri{}, ErrRedirectURIMalformed
	}
	switch strings.ToLower(parsed.scheme) {
	case "http":
		if !parsed.loopback() {
			return uri{}, ErrRedirectURIScheme
		}
	case "https":
		if !validWebHost(parsed.host) {
			return uri{}, ErrRedirectURIScheme
		}
	case "javascript", "data", "file", "vbscript", "about", "blob", "ftp", "ws", "wss", "intent", "view-source":
		return uri{}, ErrRedirectURIScheme
	}

	path := strings.ToLower(parsed.path)
	if strings.Contains(path, "%2f") || strings.Contains(path, "%5c") {
		return uri{}, ErrRedirectURIMalformed
	}
	for segment := range strings.SplitSeq(path, "/") {
		if dotSegment(segment) != 0 {
			return uri{}, ErrRedirectURIMalformed
		}
	}
	// Split on '&' before form-decoding the keys. ParseQuery can discard entire fields on a semicolon.
	for field := range strings.SplitSeq(parsed.query, "&") {
		key, _, _ := strings.Cut(field, "=")
		decoded, _ := url.QueryUnescape(key)
		switch decoded {
		case "code", "state", "iss", "error":
			return uri{}, ErrRedirectURIReservedParam
		}
	}
	return parsed, nil
}

func dotSegment(segment string) int {
	switch strings.ReplaceAll(strings.ToLower(segment), "%2e", ".") {
	case ".":
		return 1
	case "..":
		return 2
	default:
		return 0
	}
}

// uri retains original components so matching never compares parser-normalized strings.
type uri struct {
	scheme, host, port, path, query string
	hasQuery                        bool
}

func parseURI(raw string) (uri, bool) {
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || !validScheme(scheme) {
		return uri{}, false
	}
	result := uri{scheme: scheme}
	if afterSlashes, found := strings.CutPrefix(rest, "//"); found {
		authority := afterSlashes
		rest = ""
		if end := strings.IndexAny(afterSlashes, "/?"); end >= 0 {
			authority, rest = afterSlashes[:end], afterSlashes[end:]
		}
		if authority != "" {
			result.host, result.port, ok = parseAuthority(authority)
			if !ok {
				return uri{}, false
			}
		}
	} else if !strings.HasPrefix(rest, "/") {
		return uri{}, false
	}
	result.path, result.query, result.hasQuery = strings.Cut(rest, "?")
	if result.host == "" && strings.HasPrefix(result.path, "//") ||
		!validURIComponent(result.path, false) || !validURIComponent(result.query, true) {
		return uri{}, false
	}
	return result, true
}

func (u uri) loopback() bool {
	return strings.EqualFold(u.scheme, "http") &&
		(u.host == "127.0.0.1" || u.host == "[::1]" || strings.EqualFold(u.host, "localhost"))
}

func isLoopbackHost(host string) bool {
	host = strings.ToLower(strings.TrimRight(host, "."))
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

func validScheme(scheme string) bool {
	return len(scheme) > 0 && asciiAlphanumeric(scheme[0]) &&
		(scheme[0] < '0' || scheme[0] > '9') && asciiToken(scheme, "+-.")
}

func parseAuthority(authority string) (host, port string, valid bool) {
	var hasPort bool
	if strings.HasPrefix(authority, "[") {
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return "", "", false
		}
		host = authority[:end+1]
		ip, err := netip.ParseAddr(host[1:end])
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", "", false
		}
		suffix := authority[end+1:]
		if suffix != "" {
			port, hasPort = strings.CutPrefix(suffix, ":")
			if !hasPort {
				return "", "", false
			}
		}
	} else {
		host, port, hasPort = strings.Cut(authority, ":")
		if !validDNSName(host) {
			return "", "", false
		}
	}
	if hasPort {
		if _, ok := parsePort(port); !ok {
			return "", "", false
		}
	}
	return host, port, true
}

func parsePort(port string) (uint64, bool) {
	// Strip leading zeroes for numeric validation while retaining the original spelling in uri.
	trimmed := strings.TrimLeft(port, "0")
	if trimmed == "" {
		return 0, port != ""
	}
	value, err := strconv.ParseUint(trimmed, 10, 16)
	return value, err == nil
}

func validDNSName(host string) bool {
	name := strings.TrimSuffix(host, ".")
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 ||
			!asciiAlphanumeric(label[0]) || !asciiAlphanumeric(label[len(label)-1]) ||
			!asciiToken(label, "-") {
			return false
		}
	}
	return true
}

func validWebHost(host string) bool {
	if host == "" {
		return false
	}
	if host[0] == '[' {
		return true // parseAuthority already checked the complete IPv6 literal.
	}
	name := strings.TrimSuffix(host, ".")
	lastLabel := name[strings.LastIndexByte(name, '.')+1:]
	if numericHostLabel(lastLabel) {
		ip, err := netip.ParseAddr(host)
		return err == nil && ip.Is4()
	}
	return true
}

// A browser can interpret a host with a numeric final label as a legacy IPv4 spelling.
func numericHostLabel(label string) bool {
	if strings.HasPrefix(strings.ToLower(label), "0x") {
		for i := 2; i < len(label); i++ {
			if _, ok := hexNibble(label[i]); !ok {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

func validURIComponent(value string, query bool) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		switch {
		case b == '%':
			if i+2 >= len(value) {
				return false
			}
			high, highOK := hexNibble(value[i+1])
			low, lowOK := hexNibble(value[i+2])
			decoded := high<<4 | low
			if !highOK || !lowOK || decoded < ' ' || decoded == 0x7f {
				return false
			}
			i += 2
		case asciiAlphanumeric(b), strings.IndexByte("-._~!$&'()*+,;=:@/", b) >= 0, b == '?' && query:
		default:
			return false
		}
	}
	return true
}

func hexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b|32 >= 'a' && b|32 <= 'f':
		return (b | 32) - 'a' + 10, true
	default:
		return 0, false
	}
}
