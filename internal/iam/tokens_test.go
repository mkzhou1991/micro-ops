package iam

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

var apiTokenFormatRE = regexp.MustCompile(`^mgr_[0-9a-f]{8}_[A-Za-z0-9_-]{43}$`)

func intPtr(v int) *int { return &v }

func TestBuildAPIToken(t *testing.T) {
	prefixRaw := []byte{0xde, 0xad, 0xbe, 0xef}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i)
	}
	raw, prefix, tokenHash := buildAPIToken(prefixRaw, secret)

	if prefix != "mgr_deadbeef" {
		t.Fatalf("prefix = %q, want mgr_deadbeef", prefix)
	}
	if len(prefix) != 12 {
		t.Fatalf("prefix length = %d, want 12", len(prefix))
	}
	if !strings.HasPrefix(raw, prefix+"_") {
		t.Fatalf("raw token %q does not start with prefix underscore", raw)
	}
	if raw[:12] != prefix {
		t.Fatalf("raw[:12] = %q, want prefix %q", raw[:12], prefix)
	}
	if len(raw) != 56 {
		t.Fatalf("raw token length = %d, want 56", len(raw))
	}
	if !apiTokenFormatRE.MatchString(raw) {
		t.Fatalf("raw token %q does not match required format", raw)
	}
	if strings.Contains(raw, "=") {
		t.Fatalf("raw token %q must be unpadded base64url", raw)
	}
	parts := strings.Split(raw, "_")
	if len(parts) != 3 || parts[0] != "mgr" || parts[1] != "deadbeef" {
		t.Fatalf("unexpected raw token parts: %#v", parts)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("secret segment is not raw base64url: %v", err)
	}
	if !bytes.Equal(decoded, secret) {
		t.Fatalf("decoded secret = %x, want %x", decoded, secret)
	}

	sum := sha256.Sum256([]byte(raw))
	wantHash := hex.EncodeToString(sum[:])
	if tokenHash != wantHash {
		t.Fatalf("tokenHash = %q, want %q", tokenHash, wantHash)
	}
	if len(tokenHash) != 64 {
		t.Fatalf("tokenHash length = %d, want 64", len(tokenHash))
	}
}

func TestGenerateAPIToken(t *testing.T) {
	seen := make(map[string]struct{}, 20)
	for i := 0; i < 20; i++ {
		raw, prefix, tokenHash, err := generateAPIToken()
		if err != nil {
			t.Fatalf("generateAPIToken returned error: %v", err)
		}
		if !apiTokenFormatRE.MatchString(raw) {
			t.Fatalf("generated token %q does not match required format", raw)
		}
		if prefix != raw[:12] || len(prefix) != 12 {
			t.Fatalf("prefix %q does not match raw[:12] %q", prefix, raw[:12])
		}
		sum := sha256.Sum256([]byte(raw))
		if tokenHash != hex.EncodeToString(sum[:]) {
			t.Fatalf("generated token hash is not SHA-256 hex of raw token")
		}
		if _, dup := seen[raw]; dup {
			t.Fatalf("generated duplicate token %q", raw)
		}
		seen[raw] = struct{}{}
	}
}

func TestValidateTokenCreate(t *testing.T) {
	t.Run("valid defaults", func(t *testing.T) {
		got, err := validateTokenCreate(createTokenRequest{
			Name:   "  CI readonly  ",
			Scopes: []string{"hosts:read", "metrics:read", "hosts:read"},
		})
		if err != nil {
			t.Fatalf("validateTokenCreate error: %v", err)
		}
		want := normalizedTokenCreate{
			Name:          "CI readonly",
			Scopes:        []string{"hosts:read", "metrics:read"},
			ExpiresInDays: 90,
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("normalized = %#v, want %#v", got, want)
		}
	})
	for _, days := range []int{1, 30, 365} {
		got, err := validateTokenCreate(createTokenRequest{
			Name: "token", Scopes: []string{"audit:read"}, ExpiresInDays: intPtr(days),
		})
		if err != nil {
			t.Errorf("days=%d: unexpected error: %v", days, err)
		}
		if got.ExpiresInDays != days {
			t.Errorf("days=%d: got %d", days, got.ExpiresInDays)
		}
	}

	validName := "token"
	invalid := []createTokenRequest{
		{Name: "", Scopes: []string{"hosts:read"}},
		{Name: "   ", Scopes: []string{"hosts:read"}},
		{Name: strings.Repeat("a", 65), Scopes: []string{"hosts:read"}},
		{Name: "bad\nname", Scopes: []string{"hosts:read"}},
		{Name: validName, Scopes: nil},
		{Name: validName, Scopes: []string{}},
	}
	for _, req := range invalid {
		_, err := validateTokenCreate(req)
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
	}

	unknownScopes := []string{
		"users:manage", "terminal:open", "actions:execute", "actions:execute.l2",
		"ports:acl:manage", "ports:baseline:manage", "backups:restore", "threats:manage",
		"hosts:write", "unknown:scope", "", "hosts:read ",
	}
	for _, scope := range unknownScopes {
		_, err := validateTokenCreate(createTokenRequest{Name: validName, Scopes: []string{scope}})
		if scope == "hosts:read " {
			// Whitespace around a valid whitelist scope is normalized.
			if err != nil {
				t.Errorf("scope %q should be trimmed to a valid scope, got %v", scope, err)
			}
			continue
		}
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
	}
	if _, err := validateTokenCreate(createTokenRequest{Name: validName, Scopes: []string{"hosts:read", "ports:acl:manage"}}); err == nil {
		t.Error("mixed valid and dangerous scopes should be rejected")
	}

	for _, days := range []int{-1, 0, 366, 1000} {
		_, err := validateTokenCreate(createTokenRequest{
			Name: validName, Scopes: []string{"hosts:read"}, ExpiresInDays: intPtr(days),
		})
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
	}
}
