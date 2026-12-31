package actions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPreviewHashCanonicalPayload(t *testing.T) {
	expires := time.Date(2026, 1, 2, 3, 4, 5, 123456789, time.FixedZone("CST", 8*3600))
	payload := NewPreviewHashPayload("u1", "service.restart", []string{"h1", "h2"},
		map[string]any{"unit": "nginx.service"}, "变更窗口", expires, RiskL2, "summary text", "")
	wantJSON := `{"user_id":"u1","action_type":"service.restart","targets":["h1","h2"],"params":{"unit":"nginx.service"},"reason":"变更窗口","expires_at":"2026-01-01T19:04:05.123456Z","risk_level":"L2","summary":"summary text","confirmation_phrase":""}`
	raw, err := CanonicalJSON(payload)
	if err != nil {
		t.Fatalf("canonical json error: %v", err)
	}
	if string(raw) != wantJSON {
		t.Fatalf("canonical payload mismatch:\n got: %s\nwant: %s", raw, wantJSON)
	}
	sum := sha256.Sum256([]byte(wantJSON))
	wantHash := hex.EncodeToString(sum[:])
	gotHash, err := ComputePreviewHash(payload)
	if err != nil || gotHash != wantHash {
		t.Fatalf("preview hash = %s (err=%v), want %s", gotHash, err, wantHash)
	}

	// Nanoseconds below PostgreSQL timestamptz precision must not change the hash.
	expires2 := time.Date(2026, 1, 2, 3, 4, 5, 123456900, time.FixedZone("CST", 8*3600))
	payload2 := payload
	payload2.ExpiresAt = NewPreviewHashPayload("u1", "service.restart", []string{"h1", "h2"},
		map[string]any{"unit": "nginx.service"}, "变更窗口", expires2, RiskL2, "summary text", "").ExpiresAt
	hash2, _ := ComputePreviewHash(payload2)
	if hash2 != gotHash {
		t.Fatalf("sub-microsecond expiry change must not change hash")
	}
}

func TestPreviewHashSensitivity(t *testing.T) {
	expires := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	base := NewPreviewHashPayload("u1", "process.signal", []string{"h1"}, map[string]any{"pid": int64(42), "start_time": int64(100)},
		"处理异常进程", expires, RiskL2, "summary", "")
	baseHash, err := ComputePreviewHash(base)
	if err != nil {
		t.Fatalf("hash error: %v", err)
	}
	mutate := []struct {
		name string
		fn   func(*PreviewHashPayload)
	}{
		{"user", func(p *PreviewHashPayload) { p.UserID = "u2" }},
		{"action", func(p *PreviewHashPayload) { p.ActionType = "service.restart" }},
		{"targets order", func(p *PreviewHashPayload) { p.Targets = []string{"h2", "h1"} }},
		{"params", func(p *PreviewHashPayload) { p.Params = map[string]any{"pid": int64(43), "start_time": int64(100)} }},
		{"reason", func(p *PreviewHashPayload) { p.Reason = "其他原因" }},
		{"expires", func(p *PreviewHashPayload) { p.ExpiresAt = "2026-01-02T03:14:05Z" }},
		{"risk", func(p *PreviewHashPayload) { p.RiskLevel = RiskL1 }},
		{"summary", func(p *PreviewHashPayload) { p.Summary = "other summary" }},
		{"confirmation", func(p *PreviewHashPayload) { p.ConfirmationPhrase = "CONFIRM" }},
	}
	for _, tc := range mutate {
		p := base
		p.Targets = append([]string(nil), base.Targets...)
		p.Params = map[string]any{"pid": int64(42), "start_time": int64(100)}
		tc.fn(&p)
		h, err := ComputePreviewHash(p)
		if err != nil {
			t.Fatalf("%s: hash error: %v", tc.name, err)
		}
		if h == baseHash {
			t.Fatalf("%s change must alter preview hash", tc.name)
		}
	}
}

func TestPreviewHashCanonicalizesParamOrderAndNumbers(t *testing.T) {
	expires := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	targets := []string{"h1", "h2"}
	// Same logical params with different Go map insertion order and json.Number vs int64.
	pA := NewPreviewHashPayload("u1", "process.signal", targets,
		map[string]any{"pid": int64(42), "start_time": int64(100)}, "处理异常进程", expires, RiskL2, "summary", "")
	pB := NewPreviewHashPayload("u1", "process.signal", targets,
		map[string]any{"start_time": json.Number("100"), "pid": json.Number("42")}, "处理异常进程", expires, RiskL2, "summary", "")
	hA, err := ComputePreviewHash(pA)
	if err != nil {
		t.Fatalf("hash A error: %v", err)
	}
	hB, err := ComputePreviewHash(pB)
	if err != nil {
		t.Fatalf("hash B error: %v", err)
	}
	if hA != hB {
		t.Fatalf("canonical hash must ignore map order and numeric representation: %s != %s", hA, hB)
	}
	pC := pB
	pC.Targets = []string{"h2", "h1"}
	hC, _ := ComputePreviewHash(pC)
	if hC == hA {
		t.Fatalf("target order must be part of the binding hash")
	}
	rawA, _ := CanonicalJSON(pA)
	rawB, _ := CanonicalJSON(pB)
	if string(rawA) != string(rawB) {
		t.Fatalf("canonical JSON mismatch: %s vs %s", rawA, rawB)
	}
	if !strings.Contains(string(rawA), `"params":{"pid":42,"start_time":100}`) {
		t.Fatalf("params keys not canonically ordered: %s", rawA)
	}
}
