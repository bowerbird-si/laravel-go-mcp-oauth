package mcpoauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxTokenLen is the maximum byte length of a presented credential.
const MaxTokenLen = 199

const redacted = "[redacted]"

// TokenKind is the type tag placed after a credential's configured prefix.
type TokenKind string

const (
	// TokenAccess tags an access token.
	TokenAccess TokenKind = "at_"
	// TokenRefresh tags a refresh token.
	TokenRefresh TokenKind = "rt_"
	// TokenCode tags an authorization code.
	TokenCode TokenKind = "ac_"
)

// Secret holds an opaque credential and redacts its formatted and marshaled text.
type Secret struct{ value string }

// PresentedSecret wraps a presented credential without validating it.
func PresentedSecret(value string) Secret { return Secret{value: value} }

// Expose returns the credential for delivery, hashing, or verification.
func (s Secret) Expose() string { return s.value }

// String returns a redacted placeholder.
func (Secret) String() string { return redacted }

// GoString returns a redacted placeholder for Go syntax formatting.
func (Secret) GoString() string { return redacted }

// MarshalText encodes a redacted placeholder.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Digest holds a SHA-256 credential hash and redacts its formatted and marshaled text.
type Digest struct{ sum [sha256.Size]byte }

// ParseDigest reads a 64-character lowercase hexadecimal SHA-256 digest.
func ParseDigest(value string) (Digest, error) {
	var digest Digest
	if len(value) != hex.EncodedLen(len(digest.sum)) || strings.ToLower(value) != value {
		return Digest{}, ErrInvalidDigest
	}
	if _, err := hex.Decode(digest.sum[:], []byte(value)); err != nil {
		return Digest{}, ErrInvalidDigest
	}
	return digest, nil
}

// Hex returns the lowercase hexadecimal digest for storage.
func (d Digest) Hex() string { return hex.EncodeToString(d.sum[:]) }

// String returns a redacted placeholder.
func (Digest) String() string { return redacted }

// GoString returns a redacted placeholder for Go syntax formatting.
func (Digest) GoString() string { return redacted }

// MarshalText encodes a redacted placeholder.
func (Digest) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// GenerateToken returns a prefixed credential with 256 random bits in unpadded base64url.
// The prefix must leave room for the three-byte tag and 43-byte payload within MaxTokenLen.
// It panics on an unknown token kind.
func GenerateToken(prefix string, kind TokenKind) Secret {
	switch kind {
	case TokenAccess, TokenRefresh, TokenCode:
	default:
		panic("unknown OAuth token kind")
	}
	var payload [32]byte
	rand.Read(payload[:])
	return PresentedSecret(prefix + string(kind) + base64.RawURLEncoding.EncodeToString(payload[:]))
}

// DigestToken hashes a credential for lookup or storage. Check FitsToken first for presented input.
func DigestToken(token string) Digest { return Digest{sum: sha256.Sum256([]byte(token))} }

// TokenKindOf classifies a bounded credential by its prefix and tag. It does not authenticate it.
func TokenKindOf(prefix, token string) (TokenKind, bool) {
	tagged, ok := strings.CutPrefix(token, prefix)
	if !ok || !FitsToken(token) || len(tagged) <= 3 {
		return "", false
	}
	switch kind := TokenKind(tagged[:3]); kind {
	case TokenAccess, TokenRefresh, TokenCode:
		return kind, true
	default:
		return "", false
	}
}

// FitsToken reports whether a presented credential is nonempty and at most MaxTokenLen bytes.
func FitsToken(token string) bool { return len(token) > 0 && len(token) <= MaxTokenLen }

// RandomID returns an unpadded base64url identifier with 128 random bits.
func RandomID() string {
	var payload [16]byte
	rand.Read(payload[:])
	return base64.RawURLEncoding.EncodeToString(payload[:])
}

// GenerateClientID returns a random dynamic client identifier with the configured prefix.
func GenerateClientID(prefix string) string { return prefix + RandomID() }

// ValidClientID checks the byte limit and excludes control characters from a presented client ID.
func ValidClientID(id string) bool {
	return len(id) > 0 && len(id) <= 512 && utf8.ValidString(id) && strings.IndexFunc(id, unicode.IsControl) < 0
}

// SafePrefix reports whether a nonempty prefix uses ASCII alphanumerics or the supplied extra bytes.
func SafePrefix(prefix, extra string) bool { return prefix != "" && asciiToken(prefix, extra) }

// ParsePersonalAccessAuthorization reads one raw Authorization field containing an RFC 6750 bearer.
// The scheme and token must be separated by one ASCII space.
func ParsePersonalAccessAuthorization(value string) (Secret, bool) {
	scheme, token, ok := strings.Cut(value, " ")
	if !ok || !asciiEqualFold(scheme, "Bearer") || !FitsToken(token) {
		return Secret{}, false
	}
	unpadded := strings.TrimRight(token, "=")
	if unpadded == "" || !asciiToken(unpadded, "-._~+/") {
		return Secret{}, false
	}
	return PresentedSecret(token), true
}
