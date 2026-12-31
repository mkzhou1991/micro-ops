package audit

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSanitizeRedactsSecretsRecursively(t *testing.T) {
	in := map[string]any{
		"username": "alice",
		"password": "plain",
		"nested":   map[string]any{"api_key": "k", "token": "t", "safe": "ok"},
		"list":     []any{map[string]any{"SecretValue": "x", "name": "n"}},
	}
	out := sanitizeAny(in).(map[string]any)
	if out["password"] != "***" {
		t.Fatalf("password not redacted: %v", out["password"])
	}
	nested := out["nested"].(map[string]any)
	if nested["api_key"] != "***" || nested["token"] != "***" || nested["safe"] != "ok" {
		t.Fatalf("nested sanitize failed: %v", nested)
	}
	list := out["list"].([]any)
	if list[0].(map[string]any)["SecretValue"] != "***" {
		t.Fatalf("list sanitize failed: %v", list)
	}
}

func TestComputeHashCanonicalAndChainSensitive(t *testing.T) {
	ts := time.Date(2026, 12, 31, 10, 0, 0, 123456000, time.UTC)
	p1 := hashPayload{
		Seq: 1, TS: ts, ActorType: "user", Action: "HOST_APPROVED",
		Params: json.RawMessage(`{"b":2,"a":1}`), Result: "success",
	}
	p2 := hashPayload{
		Seq: 1, TS: ts, ActorType: "user", Action: "HOST_APPROVED",
		Params: json.RawMessage(`{"a":1,"b":2}`), Result: "success",
	}
	h1, err := computeHash(p1, genesisHash)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := computeHash(p2, genesisHash)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Fatal("hash must be canonical for equivalent JSON objects")
	}
	p2.Result = "failure"
	h3, _ := computeHash(p2, genesisHash)
	if h3 == h1 {
		t.Fatal("changing a non-hash field must change the hash")
	}
	h4, _ := computeHash(p1, "prev-different")
	if h4 == h1 {
		t.Fatal("changing prev_hash must change the hash")
	}
}
