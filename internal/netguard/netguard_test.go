package netguard

import (
	"context"
	"testing"
)

func TestValidateURLBlocksSSRF(t *testing.T) {
	blocked := []string{
		"http://127.0.0.1/",
		"http://localhost/",
		"http://10.0.0.5/metrics",
		"http://192.168.1.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/",
		"http://[fe80::1]/",
		"http://100.64.0.1/",
		"http://0.0.0.0/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/",
		"http://user:pass@example.com/",
		"http://240.0.0.1/",
		"http://192.0.2.10/",
		"http://[64:ff9b::7f00:1]/",
	}
	for _, raw := range blocked {
		if _, err := ValidateURL(context.Background(), raw, nil); err == nil {
			t.Errorf("expected SSRF rejection for %s", raw)
		}
	}
}

func TestAllowlistIsExplicit(t *testing.T) {
	allowed, err := ParseAllowlist([]string{"127.0.0.1", "10.10.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateURL(context.Background(), "http://127.0.0.1:8080/healthz", allowed); err != nil {
		t.Fatalf("explicit allowlist should permit loopback: %v", err)
	}
	if _, err := ValidateURL(context.Background(), "http://10.0.0.1/", allowed); err == nil {
		t.Fatal("address outside explicit allowlist must remain blocked")
	}
	if !IsForbiddenIP([]byte{127, 0, 0, 1}, nil) {
		t.Fatal("loopback must be forbidden by default")
	}
}

func TestPublicIPClassification(t *testing.T) {
	if IsForbiddenIP([]byte{93, 184, 216, 34}, nil) {
		t.Fatal("public IP should be allowed")
	}
	if !IsForbiddenIP([]byte{172, 16, 0, 1}, nil) {
		t.Fatal("private range should be forbidden")
	}
}
