package iam

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func requireHTTPError(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error (status=%d code=%s), got nil", status, code)
	}
	var he *httpError
	if !errors.As(err, &he) {
		t.Fatalf("expected *httpError, got %T: %v", err, err)
	}
	if he.status != status || he.code != code {
		t.Fatalf("got status=%d code=%q, want status=%d code=%q (message=%q)", he.status, he.code, status, code, he.message)
	}
}

func TestUserInputValidation(t *testing.T) {
	validUsernames := []string{
		"abc", "ops.user-1_2", "A_1-b.c", strings.Repeat("a", 64),
	}
	for _, username := range validUsernames {
		if !validUsername(username) {
			t.Errorf("validUsername(%q) = false, want true", username)
		}
	}
	invalidUsernames := []string{
		"", "ab", "a b", "user@example.com", "用户", strings.Repeat("a", 65), "a/b",
	}
	for _, username := range invalidUsernames {
		if validUsername(username) {
			t.Errorf("validUsername(%q) = true, want false", username)
		}
	}

	validEmails := []string{
		"", "ops@example.com", "ops.team+alerts@sub.example.co",
	}
	for _, email := range validEmails {
		if !validEmail(email) {
			t.Errorf("validEmail(%q) = false, want true", email)
		}
	}
	invalidEmails := []string{
		"not-an-email", "ops@example", "ops@example..com", "@example.com",
		"ops@example.com ", "ops@example.com\n", strings.Repeat("a", 250) + "@example.com",
	}
	for _, email := range invalidEmails {
		if validEmail(email) {
			t.Errorf("validEmail(%q) = true, want false", email)
		}
	}

	if !validDisplayName(strings.Repeat("中", 128)) {
		t.Error("128-rune display name should be valid")
	}
	if validDisplayName(strings.Repeat("中", 129)) {
		t.Error("129-rune display name should be invalid")
	}
	if validDisplayName("bad\nname") {
		t.Error("display name with control character should be invalid")
	}
	if !validDisplayName("") {
		t.Error("empty display name is allowed by the length guard")
	}

	for _, role := range []string{"admin", "operator", "viewer"} {
		if !validRole(role) {
			t.Errorf("validRole(%q) = false, want true", role)
		}
	}
	for _, role := range []string{"", "root", "Admin", "owner"} {
		if validRole(role) {
			t.Errorf("validRole(%q) = true, want false", role)
		}
	}
}

func TestPasswordValidation(t *testing.T) {
	valid := []string{"abcdefghij1", "P@ssw0rd!Long", "密码密码密码密码1a"}
	for _, password := range valid {
		if err := validateNewPassword(password); err != nil {
			t.Errorf("validateNewPassword(%q) returned %v", password, err)
		}
	}
	invalid := []string{"short1a", "onlyletters", "1234567890", strings.Repeat("a1", 129)}
	for _, password := range invalid {
		err := validateNewPassword(password)
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
	}
}

func TestNormalizeScopeGroups(t *testing.T) {
	got, err := normalizeScopeGroups([]string{" grp_prod_app ", "grp_prod_core", "grp_prod_app"})
	if err != nil {
		t.Fatalf("normalizeScopeGroups returned error: %v", err)
	}
	want := []string{"grp_prod_app", "grp_prod_core"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeScopeGroups = %#v, want %#v", got, want)
	}
	empty, err := normalizeScopeGroups(nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("empty scope groups should normalize to non-nil empty slice, got %#v err=%v", empty, err)
	}
	for _, invalid := range [][]string{{""}, {"   "}, {"grp\nbad"}, {strings.Repeat("g", 129)}} {
		_, err := normalizeScopeGroups(invalid)
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
	}
}

func TestValidateAdminTransition(t *testing.T) {
	tests := []struct {
		name              string
		currentRole       string
		currentDisabled   bool
		nextRole          string
		nextDisabled      bool
		otherActiveAdmins int
		wantConflict      bool
	}{
		{
			name: "disable last active admin", currentRole: "admin", nextRole: "admin",
			nextDisabled: true, otherActiveAdmins: 0, wantConflict: true,
		},
		{
			name: "demote last active admin", currentRole: "admin", nextRole: "operator",
			otherActiveAdmins: 0, wantConflict: true,
		},
		{
			name: "demote last active admin to viewer", currentRole: "admin", nextRole: "viewer",
			otherActiveAdmins: 0, wantConflict: true,
		},
		{
			name: "demote admin with another active admin", currentRole: "admin", nextRole: "operator",
			otherActiveAdmins: 1, wantConflict: false,
		},
		{
			name: "disable admin with another active admin", currentRole: "admin", nextRole: "admin",
			nextDisabled: true, otherActiveAdmins: 2, wantConflict: false,
		},
		{
			name: "no-op on active admin", currentRole: "admin", nextRole: "admin",
			otherActiveAdmins: 0, wantConflict: false,
		},
		{
			name: "demote already disabled admin", currentRole: "admin", currentDisabled: true,
			nextRole: "viewer", otherActiveAdmins: 0, wantConflict: false,
		},
		{
			name: "change non-admin role", currentRole: "operator", nextRole: "viewer",
			otherActiveAdmins: 0, wantConflict: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAdminTransition(tc.currentRole, tc.currentDisabled, tc.nextRole, tc.nextDisabled, tc.otherActiveAdmins)
			if tc.wantConflict {
				requireHTTPError(t, err, http.StatusConflict, "conflict")
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestTOTPAAD(t *testing.T) {
	if got, want := totpAAD("u_abc"), "config.users.totp_secret_enc:u_abc"; got != want {
		t.Fatalf("totpAAD = %q, want %q", got, want)
	}
}

func TestPrincipalCanEnforcesTokenScopesForAdmin(t *testing.T) {
	adminToken := &auth.Principal{
		Role: "admin", AuthType: "token",
		Permissions: auth.IntersectTokenPermissions("admin", []string{"hosts:read"}),
	}
	if !principalCan(adminToken, auth.PermHostsRead) {
		t.Error("admin token with hosts:read should pass hosts.read")
	}
	for _, permission := range []string{auth.PermUsersManage, auth.PermSystemManage, auth.PermAuditExport, auth.PermAuditRead} {
		if principalCan(adminToken, permission) {
			t.Errorf("admin token with only hosts:read must not pass %s", permission)
		}
	}
	adminSession := &auth.Principal{Role: "admin", AuthType: "session"}
	for _, permission := range []string{auth.PermUsersManage, auth.PermSystemManage, auth.PermAuditExport, auth.PermHostsRead} {
		if !principalCan(adminSession, permission) {
			t.Errorf("admin session should pass %s", permission)
		}
	}
	auditToken := &auth.Principal{
		Role: "operator", AuthType: "token",
		Permissions: auth.IntersectTokenPermissions("operator", []string{"audit:read"}),
	}
	if !principalCan(auditToken, auth.PermAuditRead) || principalCan(auditToken, auth.PermAuditExport) {
		t.Error("audit token should pass audit.read only, not audit.export")
	}
}

func TestRoleItems(t *testing.T) {
	items := roleItems()
	if len(items) != 3 {
		t.Fatalf("roleItems length = %d, want 3", len(items))
	}
	byRole := make(map[string]roleItem, len(items))
	for _, item := range items {
		byRole[item.Role] = item
	}
	if got := byRole["admin"].Permissions; !reflect.DeepEqual(got, []string{"*"}) {
		t.Errorf("admin permissions = %#v, want [*]", got)
	}
	if byRole["admin"].Label == "" || byRole["operator"].Label == "" || byRole["viewer"].Label == "" {
		t.Error("all roles should have a non-empty label")
	}
	if len(byRole["operator"].Permissions) == 0 || len(byRole["viewer"].Permissions) == 0 {
		t.Error("non-admin roles should expose their permission lists")
	}
	has := func(role, permission string) bool {
		for _, p := range byRole[role].Permissions {
			if p == permission {
				return true
			}
		}
		return false
	}
	if has("viewer", "*") || has("operator", "*") {
		t.Error("only admin should have wildcard permission")
	}
	if !has("viewer", "timeline.read") {
		t.Error("viewer should have timeline.read")
	}
	if has("viewer", "users.manage") || has("operator", "users.manage") {
		t.Error("non-admin roles must not have users.manage")
	}
}
