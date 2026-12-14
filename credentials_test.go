package mcpoauth

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const (
	rfcVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	rfcChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

func TestPKCE(t *testing.T) {
	if !VerifyPKCE(rfcVerifier, rfcChallenge) || VerifyPKCE(rfcChallenge, rfcChallenge) || VerifyPKCE(rfcVerifier, rfcVerifier) {
		t.Fatal("RFC 7636 vector or negative controls failed")
	}
	for _, n := range []int{0, 42, 43, 128, 129} {
		if ValidCodeVerifier(strings.Repeat("~", n)) != (n == 43 || n == 128) {
			t.Errorf("verifier validation at length %d", n)
		}
	}
	for _, r := range " \n\x00é+/=%" {
		verifier := strings.Repeat("a", 42) + string(r)
		digest := DigestToken(verifier)
		if ValidCodeVerifier(verifier) || VerifyPKCE(verifier, base64.RawURLEncoding.EncodeToString(digest.sum[:])) {
			t.Errorf("accepted verifier character %q", r)
		}
	}
	for _, n := range []int{0, 42, 43, 44} {
		if ValidCodeChallenge(strings.Repeat("a", n)) != (n == 43) {
			t.Errorf("challenge validation at length %d", n)
		}
	}
	for _, r := range ".~+/= \n\x00é" {
		challenge := rfcChallenge[:42] + string(r)
		if ValidCodeChallenge(challenge) || VerifyPKCE(rfcVerifier, challenge) {
			t.Errorf("accepted challenge character %q", r)
		}
	}
}

func TestGenerateAndClassifyCredential(t *testing.T) {
	for kind, tag := range map[TokenKind]string{TokenAccess: "demo_at_", TokenRefresh: "demo_rt_", TokenCode: "demo_ac_"} {
		value := GenerateToken("demo_", kind)
		payload, ok := strings.CutPrefix(value.Expose(), tag)
		decoded, err := base64.RawURLEncoding.DecodeString(payload)
		if !ok || err != nil || len(decoded) != 32 || value.Expose() == GenerateToken("demo_", kind).Expose() {
			t.Fatalf("invalid or repeated generated %s credential", kind)
		}
		if got, ok := TokenKindOf("demo_", value.Expose()); !ok || got != kind {
			t.Errorf("classification got %s, %v, want %s", got, ok, kind)
		}
		assertRedacted(t, value)
	}
	for _, token := range []string{"", "mcp_at_", "mcp_c_example", "mcp_xx_example", "other_at_example", "mcp_at_" + strings.Repeat("x", MaxTokenLen)} {
		if _, ok := TokenKindOf("mcp_", token); ok {
			t.Errorf("classified invalid token of length %d", len(token))
		}
	}
	if FitsToken("") || !FitsToken(strings.Repeat("x", MaxTokenLen)) ||
		FitsToken(strings.Repeat("x", MaxTokenLen+1)) || FitsToken(strings.Repeat("é", MaxTokenLen)) {
		t.Fatal("token byte limit mismatch")
	}
}

func assertRedacted(t *testing.T, value any) {
	t.Helper()
	for _, pattern := range []string{"%s", "%v", "%+v", "%#v", "%q"} {
		if got := strings.Trim(fmt.Sprintf(pattern, value), "\""); got != "[redacted]" {
			t.Errorf("format %s failed to redact credential", pattern)
		}
	}
	encoded, err := json.Marshal(value)
	if err != nil || string(encoded) != `"[redacted]"` {
		t.Error("JSON text failed to redact credential")
	}
}

func TestDigest(t *testing.T) {
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	got := DigestToken("abc")
	decoded, err := ParseDigest(want)
	if err != nil || got != decoded || got.Hex() != want {
		t.Fatal("incorrect SHA-256 digest")
	}
	assertRedacted(t, got)
	for _, raw := range []string{"", want[1:], want + "0", strings.ToUpper(want), strings.Repeat("z", 64)} {
		if _, err := ParseDigest(raw); err != ErrInvalidDigest {
			t.Errorf("ParseDigest got %v, want invalid digest", err)
		}
	}
}

func TestRandomIdentifiers(t *testing.T) {
	pending := RandomID()
	client := GenerateClientID("demo_c_")
	payload, ok := strings.CutPrefix(client, "demo_c_")
	if !ok || client == GenerateClientID("demo_c_") || pending == RandomID() {
		t.Fatal("incorrect or repeated generated identifiers")
	}
	for _, id := range []string{pending, payload} {
		if decoded, err := base64.RawURLEncoding.DecodeString(id); err != nil || len(decoded) != 16 {
			t.Error("identifier does not hold 128 unpadded random bits")
		}
	}
	if !ValidClientID(strings.Repeat("x", 512)) || ValidClientID(strings.Repeat("x", 513)) ||
		ValidClientID("") || ValidClientID("id\u0085") || !SafePrefix("demo-7_", "_-") ||
		SafePrefix("test.", "_-") || SafePrefix("té", "_-") || SafePrefix("", "_-") {
		t.Fatal("client ID or prefix validation mismatch")
	}
}

func TestPersonalAccessAuthorization(t *testing.T) {
	for _, token := range []string{"pat_read", "A-._~+/09===", strings.Repeat("a", MaxTokenLen)} {
		got, ok := ParsePersonalAccessAuthorization("bEaReR " + token)
		if !ok || got.Expose() != token {
			t.Fatal("valid bearer was not parsed")
		}
	}
	for _, raw := range []string{"", "Bearer", "Bearer ", "Bearer\tpat_read", "Bearer  pat_read", "Bearer pat_read ",
		" Bearer pat_read", "Bearer =", "Bearer ===", "Bearer a=b", "Bearer a==b", "Bearer a,b", "Bearer é", "Bearer a\x00",
		"Bearer a\xff", "Bearer " + strings.Repeat("z", MaxTokenLen+1), "Basic synthetic"} {
		if _, ok := ParsePersonalAccessAuthorization(raw); ok {
			t.Errorf("accepted malformed header of length %d", len(raw))
		}
	}
}

func TestULIDs(t *testing.T) {
	var highest [16]byte
	for i := range highest {
		highest[i] = 255
	}
	if got := encodeULID(highest); got != "7ZZZZZZZZZZZZZZZZZZZZZZZZZ" {
		t.Fatalf("maximum ULID encoded as %s", got)
	}
	at := time.UnixMilli(1469918176385)
	first, later, random := NewULID(at), NewULID(at.Add(time.Millisecond)), NewRandomULID()
	if first[:10] != "01ARYZ6S41" || first >= later || random == NewRandomULID() || first == NewULID(at) {
		t.Fatal("unexpected timestamp encoding, order or entropy")
	}
	if got := NewULID(time.Unix(-1, 0)); got[:10] != "0000000000" {
		t.Errorf("negative time has timestamp %q", got[:10])
	}
	if got := NewULID(time.Unix(1<<50, 0)); got[:10] != "7ZZZZZZZZZ" {
		t.Errorf("out-of-range time has timestamp %q", got[:10])
	}
	for _, id := range []string{first, later, random} {
		if len(id) != 26 || id[0] > '7' || strings.Trim(id, crockford) != "" {
			t.Errorf("invalid ULID %q", id)
		}
	}
}
