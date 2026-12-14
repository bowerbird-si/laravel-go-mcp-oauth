package mcpoauth

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"unicode/utf8"
)

// IsGuestMessage reports whether a request is a single JSON-RPC 2.0 POST invoking an allowed method.
// Set hasContentType only when the request has exactly one Content-Type field.
func IsGuestMessage(httpMethod, contentType string, hasContentType bool, body []byte, guestMethods []string) bool {
	if httpMethod != "POST" || !hasContentType || len(guestMethods) == 0 {
		return false
	}
	kind, _, _ := strings.Cut(contentType, ";")
	if !asciiEqualFold(strings.TrimSpace(kind), "application/json") ||
		!utf8.Valid(body) || firstJSONByte(body) != '{' || !json.Valid(body) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.Token() // The validated body starts with an object.
	var version, method *string
	seen := make(map[string]struct{})
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return false
		}
		if _, duplicate := seen[key]; duplicate {
			return false
		}
		seen[key] = struct{}{}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
		var field **string
		switch key {
		case "jsonrpc":
			field = &version
		case "method":
			field = &method
		case "params":
			if kind := firstJSONByte(value); kind != '{' && kind != '[' {
				return false
			}
			continue
		case "id":
			switch firstJSONByte(value) {
			case '"':
				if !pairedSurrogates(value) {
					return false
				}
			case 't', 'f', '{', '[':
				return false
			}
			continue
		default:
			// encoding/json v1 also matches struct fields using Unicode case folding.
			if strings.EqualFold(key, "jsonrpc") || strings.EqualFold(key, "method") ||
				strings.EqualFold(key, "params") || strings.EqualFold(key, "id") {
				return false
			}
			continue
		}
		if !pairedSurrogates(value) || json.Unmarshal(value, field) != nil || *field == nil {
			return false
		}
	}
	return version != nil && *version == "2.0" && method != nil && slices.Contains(guestMethods, *method)
}

func firstJSONByte(data []byte) byte {
	for _, b := range data {
		switch b {
		case ' ', '\t', '\r', '\n':
		default:
			return b
		}
	}
	return 0
}
