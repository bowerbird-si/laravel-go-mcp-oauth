package mcpoauth

import (
	"maps"
	"slices"
	"strings"
)

// OfflineAccess is the scope that requests a refresh token.
const OfflineAccess = "offline_access"

// ValidScopeToken reports whether scope is a single RFC 6749 scope token.
func ValidScopeToken(scope string) bool {
	for i := 0; i < len(scope); i++ {
		b := scope[i]
		if b < '!' || b > '~' || b == '"' || b == '\\' {
			return false
		}
	}
	return scope != ""
}

// ParseScopes parses a space-separated scope list, preserving first occurrences and case.
func ParseScopes(scopes string) ([]string, error) {
	seen := make(map[string]bool)
	var parsed []string
	for scope := range strings.SplitSeq(scopes, " ") {
		if !ValidScopeToken(scope) {
			return nil, ErrInvalidScopeSyntax
		}
		if !seen[scope] {
			parsed = append(parsed, scope)
			seen[scope] = true
		}
	}
	return parsed, nil
}

// GrantedScopes selects configured scopes in request order. An omitted or empty request selects
// the first configured scope and offline access. Validate nonempty input with ParseScopes first.
func GrantedScopes(requested *string, configured []string) []string {
	if requested == nil || *requested == "" {
		if len(configured) > 0 && configured[0] != OfflineAccess {
			return []string{configured[0], OfflineAccess}
		}
		return []string{OfflineAccess}
	}
	parsed, _ := ParseScopes(*requested)
	scopes := slices.DeleteFunc(parsed, func(scope string) bool {
		return scope != OfflineAccess && !slices.Contains(configured, scope)
	})
	if len(scopes) == 0 {
		for _, scope := range configured {
			if scope != OfflineAccess {
				return []string{scope}
			}
		}
	}
	return scopes
}

// SameScopeSet compares scope lists without regard to order or duplication.
func SameScopeSet(left, right []string) bool {
	return maps.Equal(scopeSet(left), scopeSet(right))
}

func scopeSet(scopes []string) map[string]struct{} {
	set := make(map[string]struct{}, len(scopes))
	for _, scope := range scopes {
		set[scope] = struct{}{}
	}
	return set
}

// NarrowScopes keeps all granted scopes for an omitted request or selects a validated subset.
func NarrowScopes(requested *string, granted []string) ([]string, error) {
	if requested == nil {
		return slices.Clone(granted), nil
	}
	scopes, err := ParseScopes(*requested)
	if err != nil {
		return nil, err
	}
	for _, scope := range scopes {
		if !slices.Contains(granted, scope) {
			return nil, ErrScopeNotGranted
		}
	}
	return scopes, nil
}

// JoinScopes serializes validated scope tokens in their supplied order.
func JoinScopes(scopes []string) string { return strings.Join(scopes, " ") }
