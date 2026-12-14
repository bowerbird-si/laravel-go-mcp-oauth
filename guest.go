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
	for decoder.More() {
		key, _ := decoder.Token()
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
		default:
			continue
		}
		if *field != nil || !pairedSurrogates(value) || json.Unmarshal(value, field) != nil || *field == nil {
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
