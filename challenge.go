package mcpoauth

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// BearerError supplies the optional OAuth error attributes for a 401 challenge.
type BearerError struct {
	// Code is the OAuth error code.
	Code string
	// Description is the OAuth error description.
	Description string
}

// QuoteChallengeValue quotes an HTTP authentication attribute and escapes quotes and backslashes.
func QuoteChallengeValue(value string) (string, error) {
	if !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", ErrChallengeControlChar
	}
	var quoted strings.Builder
	quoted.Grow(len(value) + 2)
	quoted.WriteByte('"')
	for _, r := range value {
		if r == '"' || r == '\\' {
			quoted.WriteByte('\\')
		}
		quoted.WriteRune(r)
	}
	quoted.WriteByte('"')
	return quoted.String(), nil
}

// UnauthorizedChallenge builds the 401 bearer challenge, appending offline access to the supplied
// scopes. Pass nil for failure when no token was sent.
func UnauthorizedChallenge(metadataURL string, scopes []string, failure *BearerError) (string, error) {
	metadata, err := QuoteChallengeValue(metadataURL)
	if err != nil {
		return "", err
	}
	seen := map[string]bool{OfflineAccess: true}
	offered := make([]string, 0, len(scopes)+1)
	for _, scope := range scopes {
		if !seen[scope] {
			seen[scope] = true
			offered = append(offered, scope)
		}
	}
	scope, err := QuoteChallengeValue(JoinScopes(append(offered, OfflineAccess)))
	if err != nil {
		return "", err
	}
	header := "Bearer resource_metadata=" + metadata + ", scope=" + scope
	if failure == nil {
		return header, nil
	}
	code, err := QuoteChallengeValue(failure.Code)
	if err != nil {
		return "", err
	}
	description, err := QuoteChallengeValue(failure.Description)
	if err != nil {
		return "", err
	}
	return header + ", error=" + code + ", error_description=" + description, nil
}

// InsufficientScopeChallenge builds the 403 bearer challenge with the missing scopes.
func InsufficientScopeChallenge(metadataURL string, missingScopes []string) (string, error) {
	scope, err := QuoteChallengeValue(JoinScopes(missingScopes))
	if err != nil {
		return "", err
	}
	metadata, err := QuoteChallengeValue(metadataURL)
	if err != nil {
		return "", err
	}
	return `Bearer error="insufficient_scope", scope=` + scope + ", resource_metadata=" + metadata, nil
}

// ErrorBody builds the JSON object for an OAuth error response.
func ErrorBody(code, description string) map[string]string {
	return map[string]string{"error": code, "error_description": description}
}
