package iam

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/mkzhou1991/micro-ops/internal/api"
)

func decodeSettingsJSON(t *testing.T, body string) (settingsPatch, error) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPatch, "/settings", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	var patch settingsPatch
	err := api.DecodeJSON(req, &patch)
	return patch, err
}

func TestSettingsDecodeStrictness(t *testing.T) {
	unknownBodies := []string{
		`{"site_name":"Ops","totp_enabled":false}`,
		`{"disable_totp":true}`,
		`{"master_key":"nope"}`,
		`{"session_timeout_minutes":"60"}`,
		`{"allow_ai_external_egress":"true"}`,
		`{"site_name":123}`,
		`{"probe_allowed_cidrs":"10.0.0.0/8"}`,
		`{"site_name":"Ops"} {"site_name":"Again"}`,
	}
	for _, body := range unknownBodies {
		if _, err := decodeSettingsJSON(t, body); err == nil {
			t.Errorf("body %s should be rejected by strict decoding", body)
		}
	}
	patch, err := decodeSettingsJSON(t, `{"site_name":" Ops ","session_timeout_minutes":60,"allow_ai_external_egress":true}`)
	if err != nil {
		t.Fatalf("valid body rejected: %v", err)
	}
	changes, err := validateSettingsPatch(patch)
	if err != nil {
		t.Fatalf("validateSettingsPatch valid body returned %v", err)
	}
	want := map[string]any{
		settingSiteName:              "Ops",
		settingSessionTimeout:        60,
		settingAllowAIExternalEgress: true,
	}
	if !reflect.DeepEqual(changes, want) {
		t.Fatalf("changes = %#v, want %#v", changes, want)
	}
}

func TestValidateSettingsPatch(t *testing.T) {
	strPtr := func(v string) *string { return &v }
	boolPtr := func(v bool) *bool { return &v }
	slicePtr := func(v []string) *[]string { return &v }

	t.Run("boundaries", func(t *testing.T) {
		for _, minutes := range []int{15, 720} {
			changes, err := validateSettingsPatch(settingsPatch{SessionTimeoutMinutes: intPtr(minutes)})
			if err != nil {
				t.Fatalf("minutes=%d: unexpected error %v", minutes, err)
			}
			if changes[settingSessionTimeout] != minutes {
				t.Fatalf("minutes=%d: got %#v", minutes, changes[settingSessionTimeout])
			}
		}
		for _, allow := range []bool{false, true} {
			changes, err := validateSettingsPatch(settingsPatch{AllowAIExternalEgress: boolPtr(allow)})
			if err != nil {
				t.Fatalf("allow=%v: unexpected error %v", allow, err)
			}
			if changes[settingAllowAIExternalEgress] != allow {
				t.Fatalf("allow=%v: got %#v", allow, changes[settingAllowAIExternalEgress])
			}
		}
	})

	t.Run("invalid values", func(t *testing.T) {
		cases := []settingsPatch{
			{SiteName: strPtr("")},
			{SiteName: strPtr("   ")},
			{SiteName: strPtr(strings.Repeat("a", 65))},
			{SiteName: strPtr("bad\nname")},
			{SessionTimeoutMinutes: intPtr(14)},
			{SessionTimeoutMinutes: intPtr(721)},
		}
		for _, patch := range cases {
			_, err := validateSettingsPatch(patch)
			requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
		}
		if _, err := validateSettingsPatch(settingsPatch{}); err == nil {
			t.Error("empty patch should fail validation")
		}
	})

	t.Run("probe cidrs require restart", func(t *testing.T) {
		_, err := validateSettingsPatch(settingsPatch{
			ProbeAllowedCIDRs: slicePtr([]string{"10.0.0.0/8", "2001:db8::/32"}),
		})
		var he *httpError
		if !errors.As(err, &he) {
			t.Fatalf("expected *httpError, got %T: %v", err, err)
		}
		if he.status != http.StatusUnprocessableEntity || he.code != "restart_required" {
			t.Fatalf("got status=%d code=%q, want 422 restart_required", he.status, he.code)
		}
		if !strings.Contains(strings.ToLower(he.message), "restart") {
			t.Fatalf("message %q should mention restart", he.message)
		}
		// A mixed patch must not partially apply site_name when probe CIDRs are rejected.
		_, err = validateSettingsPatch(settingsPatch{
			SiteName:          strPtr("Ops"),
			ProbeAllowedCIDRs: slicePtr([]string{"10.0.0.0/8"}),
		})
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "restart_required")
	})

	t.Run("invalid probe cidrs", func(t *testing.T) {
		for _, cidrs := range [][]string{{"10.0.0.1"}, {"not-a-cidr"}, {""}, {strings.Repeat("a", 65)}} {
			_, err := validateSettingsPatch(settingsPatch{ProbeAllowedCIDRs: slicePtr(cidrs)})
			requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
		}
	})
}
