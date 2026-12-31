package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("Correct-Horse-42")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(hash, "$argon2id$") {
		t.Fatalf("unexpected hash format: %s", hash)
	}
	if !VerifyPassword(hash, "Correct-Horse-42") {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(hash, "wrong-password-42") {
		t.Fatal("wrong password accepted")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
}

func TestPasswordStrength(t *testing.T) {
	if err := ValidatePasswordStrength("abcdefghij"); err == nil {
		t.Fatal("all-letter password accepted")
	}
	if err := ValidatePasswordStrength("1234567890"); err == nil {
		t.Fatal("all-digit password accepted")
	}
	if err := ValidatePasswordStrength("abcdef12345"); err != nil {
		t.Fatalf("valid password rejected: %v", err)
	}
}

func TestTOTPRFC6238Vector(t *testing.T) {
	// RFC 6238 SHA-1 test secret "12345678901234567890".
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := totpCode(secret, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("totpCode: %v", err)
	}
	if code != "287082" {
		t.Fatalf("RFC 6238 vector: want 287082, got %s", code)
	}
	if !VerifyTOTP(secret, "287082", time.Unix(59, 0).UTC()) {
		t.Fatal("valid TOTP rejected")
	}
	if VerifyTOTP(secret, "000000", time.Unix(59, 0).UTC()) {
		t.Fatal("invalid TOTP accepted")
	}
	// ±1 time step is allowed.
	prev, _ := totpCode(secret, time.Unix(29, 0).UTC())
	if !VerifyTOTP(secret, prev, time.Unix(59, 0).UTC()) {
		t.Fatal("previous TOTP step should be accepted")
	}
}

func TestVerifyTOTPStepReturnsMatchedStep(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	now := time.Unix(120, 0).UTC()
	code, _ := totpCode(secret, now)
	step, ok := VerifyTOTPStep(secret, code, now)
	if !ok || step != now.Unix()/30 {
		t.Fatalf("step=%d ok=%v", step, ok)
	}
	if _, ok := VerifyTOTPStep(secret, "000000", now); ok {
		t.Fatal("invalid code accepted")
	}
}

func TestRBACRolesAndTokens(t *testing.T) {
	if !PermissionSet("admin")["*"] {
		t.Fatal("admin should be wildcard")
	}
	if !PermissionSet("operator")[PermPortACLManage] {
		t.Fatal("operator should be allowed port ACL management")
	}
	if PermissionSet("viewer")[PermNetworkFlowsRead] {
		t.Fatal("viewer must not get network.flows.read by default")
	}
	if PermissionSet("viewer")[PermPortACLManage] {
		t.Fatal("viewer must not manage port ACL")
	}
	if ValidTokenScopes([]string{"ports:acl:manage"}) {
		t.Fatal("dangerous token scope should be rejected")
	}
	perms := IntersectTokenPermissions("viewer", []string{"network:flows:read", "alerts:write"})
	if len(perms) != 0 {
		t.Fatalf("viewer token should not gain write or flow permissions, got %v", perms)
	}
	perms = IntersectTokenPermissions("operator", []string{"alerts:write", "hosts:read"})
	if !perms[PermAlertsManage] || !perms[PermHostsRead] || len(perms) != 2 {
		t.Fatalf("unexpected operator token permissions: %v", perms)
	}
}

func TestAdminAPITokenDoesNotGainWildcard(t *testing.T) {
	p := &Principal{
		Role: "admin", AuthType: "token",
		Permissions: IntersectTokenPermissions("admin", []string{"hosts:read"}),
	}
	if !p.Can(PermHostsRead) {
		t.Fatal("scoped admin token should keep its granted read permission")
	}
	if p.Can(PermAlertsManage) || p.Can(PermUsersManage) || p.Can(PermPortACLManage) {
		t.Fatal("scoped admin token must not inherit wildcard admin permissions")
	}
	sessionAdmin := &Principal{Role: "admin", AuthType: "session"}
	if !sessionAdmin.Can(PermPortACLManage) {
		t.Fatal("interactive admin should have wildcard permissions")
	}
}
