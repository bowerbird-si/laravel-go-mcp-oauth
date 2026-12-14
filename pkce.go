package mcpoauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

// ValidCodeVerifier reports whether verifier has 43 to 128 RFC 7636 unreserved characters.
func ValidCodeVerifier(verifier string) bool {
	return len(verifier) >= 43 && len(verifier) <= 128 && asciiToken(verifier, "-._~")
}

// ValidCodeChallenge reports whether challenge has exactly 43 unpadded base64url characters.
func ValidCodeChallenge(challenge string) bool {
	return len(challenge) == 43 && asciiToken(challenge, "-_")
}

// VerifyPKCE verifies an S256 challenge against a verifier using a constant-time comparison.
func VerifyPKCE(verifier, challenge string) bool {
	if !ValidCodeVerifier(verifier) || !ValidCodeChallenge(challenge) {
		return false
	}
	digest := sha256.Sum256([]byte(verifier))
	expected := base64.RawURLEncoding.EncodeToString(digest[:])
	return subtle.ConstantTimeCompare([]byte(expected), []byte(challenge)) == 1
}

func asciiAlphanumeric(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

func asciiToken(value, extra string) bool {
	for i := 0; i < len(value); i++ {
		if !asciiAlphanumeric(value[i]) && strings.IndexByte(extra, value[i]) < 0 {
			return false
		}
	}
	return true
}

func asciiEqualFold(value, expected string) bool {
	// All callers use ASCII expected values. Check the byte length first so
	// Unicode simple folding cannot turn an alternate spelling into a match.
	return len(value) == len(expected) && strings.EqualFold(value, expected)
}
