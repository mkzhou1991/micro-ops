package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/netguard"
)

func TestChannelConfigEncryptDecryptRoundTripAndMask(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	channelID := "ch_roundtrip"
	cases := []struct {
		typ     string
		raw     string
		secrets []string
		check   func(t *testing.T, mask map[string]any, maskJSON string)
	}{
		{
			typ:     "webhook",
			raw:     `{"url":"https://hooks.example.com/services/T000/B000/SUPERSECRETPATH?token=QUERYSECRET","secret":"whsec_TOPSECRET","headers":{"Authorization":"Bearer HEADERSECRET","X-Custom":"yes"}}`,
			secrets: []string{"whsec_TOPSECRET", "SUPERSECRETPATH", "QUERYSECRET", "HEADERSECRET", "Bearer"},
			check: func(t *testing.T, mask map[string]any, maskJSON string) {
				if mask["url_host"] != "hooks.example.com" {
					t.Errorf("webhook url_host = %v", mask["url_host"])
				}
				if mask["has_secret"] != true || mask["header_count"] != 2 {
					t.Errorf("unexpected webhook mask: %v", mask)
				}
			},
		},
		{
			typ:     "feishu",
			raw:     `{"url":"https://open.feishu.cn/open-apis/bot/v2/hook/FEISHU-TOKEN-123","secret":"feishu_TOPSECRET"}`,
			secrets: []string{"FEISHU-TOKEN-123", "feishu_TOPSECRET"},
			check: func(t *testing.T, mask map[string]any, maskJSON string) {
				if mask["url_host"] != "open.feishu.cn" || mask["has_secret"] != true {
					t.Errorf("unexpected feishu mask: %v", mask)
				}
			},
		},
		{
			typ:     "smtp",
			raw:     `{"host":"smtp.example.com","port":465,"username":"mailer-bot","password":"SMTP-TOPSECRET","from":"ops@example.com","to":["alice@example.org","bob@example.org"],"tls":true}`,
			secrets: []string{"SMTP-TOPSECRET", "mailer-bot", "alice@example.org", "bob@example.org"},
			check: func(t *testing.T, mask map[string]any, maskJSON string) {
				if mask["host"] != "smtp.example.com" || mask["port"] != 465 {
					t.Errorf("unexpected smtp mask: %v", mask)
				}
				if mask["has_secret"] != true || mask["has_username"] != true {
					t.Errorf("unexpected smtp secret flags: %v", mask)
				}
				domains, _ := mask["to_domains"].([]string)
				if len(domains) != 1 || domains[0] != "example.org" {
					t.Errorf("smtp to_domains = %v", mask["to_domains"])
				}
				if !strings.Contains(maskJSON, "example.org") {
					t.Errorf("mask should preserve recipient domain: %s", maskJSON)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.typ, func(t *testing.T) {
			_, plain, err := normalizeChannelConfig(tc.typ, json.RawMessage(tc.raw))
			if err != nil {
				t.Fatalf("normalize config: %v", err)
			}
			enc, err := encryptChannelConfig(key, channelID, plain)
			if err != nil {
				t.Fatalf("encrypt: %v", err)
			}
			if !strings.HasPrefix(enc, "v1:") {
				t.Fatalf("ciphertext missing version prefix")
			}
			for _, secret := range tc.secrets {
				if strings.Contains(enc, secret) {
					t.Errorf("ciphertext leaked %q", secret)
				}
			}
			dec, err := decryptChannelConfig(key, channelID, enc)
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			var got, want map[string]any
			if err := json.Unmarshal(dec, &got); err != nil {
				t.Fatalf("decrypted JSON invalid: %v", err)
			}
			_ = json.Unmarshal(plain, &want)
			gotJSON, _ := json.Marshal(got)
			wantJSON, _ := json.Marshal(want)
			if string(gotJSON) != string(wantJSON) {
				t.Fatalf("round-trip mismatch:\n got=%s\nwant=%s", gotJSON, wantJSON)
			}
			// AAD binds ciphertext to the channel ID.
			if _, err := decryptChannelConfig(key, "ch_other", enc); err == nil {
				t.Fatal("decrypt with wrong channel AAD must fail")
			}
			if _, err := decryptChannelConfig(bytes.Repeat([]byte{0x24}, 32), channelID, enc); err == nil {
				t.Fatal("decrypt with wrong key must fail")
			}
			mask, err := channelConfigMask(tc.typ, dec)
			if err != nil {
				t.Fatalf("mask: %v", err)
			}
			maskJSONBytes, _ := json.Marshal(mask)
			maskJSON := string(maskJSONBytes)
			if mask["type"] != tc.typ {
				t.Errorf("mask type = %v, want %s", mask["type"], tc.typ)
			}
			for _, secret := range tc.secrets {
				if strings.Contains(maskJSON, secret) {
					t.Errorf("mask leaked %q: %s", secret, maskJSON)
				}
			}
			tc.check(t, mask, maskJSON)
		})
	}
}

func TestSendChannelDecryptFailureDoesNotLeakCiphertext(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	ch := &channelForSend{ID: "ch_bad", Name: "bad", Type: "webhook", Enabled: true,
		ConfigEnc: "v1:not-a-valid-ciphertext-SUPERSECRET"}
	err := sendChannel(context.Background(), nil, key, ch, []byte(`{"event":"test","alert":{},"sent_at":"2026-01-01T00:00:00Z"}`))
	if err == nil {
		t.Fatal("expected decrypt failure")
	}
	if err.retryable {
		t.Fatal("decrypt failure must be permanent")
	}
	if strings.Contains(err.Error(), "SUPERSECRET") || strings.Contains(err.Error(), "v1:") {
		t.Fatalf("decrypt error leaked ciphertext: %v", err)
	}
	if err.Error() != "渠道配置解密失败" {
		t.Fatalf("unexpected decrypt error message: %q", err.Error())
	}
}

type capturedHTTP struct {
	method  string
	path    string
	headers http.Header
	body    []byte
}

func TestWebhookUsesNetguardAndSignsPayload(t *testing.T) {
	captured := make(chan capturedHTTP, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		captured <- capturedHTTP{method: r.Method, path: r.URL.Path, headers: r.Header.Clone(), body: body}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	secret := "whsec_test_secret"
	cfg := &WebhookConfig{
		URL: srv.URL + "/hook", Secret: secret,
		Headers: map[string]string{"X-Custom": "yes"},
	}
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	payload, err := buildDeliveryPayload(eventTest, map[string]any{}, now)
	if err != nil {
		t.Fatal(err)
	}

	// Without an explicit allowlist loopback is blocked before any request.
	if err := sendWebhook(context.Background(), nil, cfg, payload); err == nil {
		t.Fatal("webhook to loopback must be blocked without allowlist")
	} else if err.retryable {
		t.Fatalf("SSRF block must be permanent, got retryable: %v", err)
	}
	select {
	case req := <-captured:
		t.Fatalf("blocked webhook still reached httptest server: %+v", req)
	default:
	}

	allowed, err := netguard.ParseAllowlist([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sendWebhook(context.Background(), allowed, cfg, payload); err != nil {
		t.Fatalf("allowlisted webhook failed: %v", err)
	}
	req := <-captured
	if req.method != http.MethodPost || req.path != "/hook" {
		t.Fatalf("unexpected request line: %s %s", req.method, req.path)
	}
	if req.headers.Get("Content-Type") != "application/json" {
		t.Fatalf("Content-Type = %q", req.headers.Get("Content-Type"))
	}
	if req.headers.Get("X-Custom") != "yes" {
		t.Fatalf("custom header missing: %v", req.headers)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(req.body)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := req.headers.Get("X-MicroOps-Signature"); got != wantSig {
		t.Fatalf("signature = %q, want %q", got, wantSig)
	}
	var got struct {
		Event  string         `json:"event"`
		Alert  map[string]any `json:"alert"`
		SentAt string         `json:"sent_at"`
	}
	if err := json.Unmarshal(req.body, &got); err != nil {
		t.Fatalf("payload JSON invalid: %v", err)
	}
	if got.Event != eventTest || got.Alert == nil || got.SentAt == "" {
		t.Fatalf("unexpected payload: %s", string(req.body))
	}
}

func TestFeishuUsesNetguardAndSignature(t *testing.T) {
	captured := make(chan capturedHTTP, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		captured <- capturedHTTP{method: r.Method, headers: r.Header.Clone(), body: body}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer srv.Close()

	cfg := &FeishuConfig{URL: srv.URL + "/bot", Secret: "feishu_secret"}
	payload, _ := buildDeliveryPayload(eventTest, map[string]any{}, time.Now().UTC())

	if err := sendFeishu(context.Background(), nil, cfg, payload); err == nil {
		t.Fatal("feishu loopback must be blocked without allowlist")
	}
	select {
	case req := <-captured:
		t.Fatalf("blocked feishu request reached server: %+v", req)
	default:
	}
	allowed, _ := netguard.ParseAllowlist([]string{"127.0.0.1"})
	if err := sendFeishu(context.Background(), allowed, cfg, payload); err != nil {
		t.Fatalf("allowlisted feishu failed: %v", err)
	}
	req := <-captured
	var body map[string]any
	if err := json.Unmarshal(req.body, &body); err != nil {
		t.Fatalf("feishu body invalid: %v", err)
	}
	if body["msg_type"] != "text" {
		t.Fatalf("msg_type = %v", body["msg_type"])
	}
	content, _ := body["content"].(map[string]any)
	text, _ := content["text"].(string)
	if !strings.Contains(text, "测试") {
		t.Fatalf("unexpected feishu text: %q", text)
	}
	ts, _ := body["timestamp"].(string)
	if ts == "" {
		t.Fatalf("signed feishu request missing timestamp: %v", body)
	}
	mac := hmac.New(sha256.New, []byte(ts+"\n"+cfg.Secret))
	wantSign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if body["sign"] != wantSign {
		t.Fatalf("feishu sign = %v, want %s", body["sign"], wantSign)
	}

	// Without a secret the body is exactly msg_type + content.
	cfg.Secret = ""
	if err := sendFeishu(context.Background(), allowed, cfg, payload); err != nil {
		t.Fatalf("feishu without secret failed: %v", err)
	}
	req = <-captured
	body = map[string]any{}
	_ = json.Unmarshal(req.body, &body)
	if len(body) != 2 || body["msg_type"] != "text" || body["content"] == nil {
		t.Fatalf("unsigned feishu body should only contain msg_type/content: %v", body)
	}
}

func TestFeishuBusinessErrorIsPermanent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"code":19001,"msg":"param invalid: sign"}`))
	}))
	defer srv.Close()
	allowed, _ := netguard.ParseAllowlist([]string{"127.0.0.1"})
	err := sendFeishu(context.Background(), allowed, &FeishuConfig{URL: srv.URL}, []byte(`{"event":"test","alert":{},"sent_at":"2026-01-01T00:00:00Z"}`))
	if err == nil || err.retryable {
		t.Fatalf("feishu business error must be permanent, got %v", err)
	}
}

func TestSMTPHostValidationUsesNetguard(t *testing.T) {
	ctx := context.Background()
	if _, err := resolveAllowedSMTPIPs(ctx, "127.0.0.1", nil); err == nil {
		t.Fatal("SMTP loopback host must be blocked without allowlist")
	} else if !strings.Contains(err.Error(), "被安全策略拒绝") {
		t.Fatalf("unexpected SMTP guard error: %v", err)
	}
	allowed, err := netguard.ParseAllowlist([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ips, err := resolveAllowedSMTPIPs(ctx, "127.0.0.1", allowed)
	if err != nil || len(ips) != 1 || !ips[0].Equal([]byte{127, 0, 0, 1}) {
		t.Fatalf("allowlisted SMTP IP = %v, err = %v", ips, err)
	}
	cfg := &SMTPConfig{Host: "127.0.0.1", Port: 25, From: "ops@example.com", To: []string{"a@example.org"}}
	payload, _ := buildDeliveryPayload(eventTest, map[string]any{}, time.Now().UTC())
	sendErr := sendSMTP(ctx, nil, cfg, payload)
	if sendErr == nil {
		t.Fatal("sendSMTP must be blocked by netguard without allowlist")
	}
	if sendErr.retryable || !strings.Contains(sendErr.Error(), "被安全策略拒绝") {
		t.Fatalf("unexpected SMTP send guard error: retryable=%v err=%v", sendErr.retryable, sendErr)
	}
}

func TestBuildSMTPMessageHeadersSanitized(t *testing.T) {
	cfg := &SMTPConfig{Host: "smtp.example.com", Port: 587, From: "ops@example.com", To: []string{"a@example.org", "b@example.org"}}
	payload, _ := buildDeliveryPayload(eventAlertFired, map[string]any{
		"summary":  "CPU 使用率过高 · web-01\r\nBcc: attacker@example.net",
		"severity": "critical", "host_name": "web-01", "value": 95.0, "threshold": 85.0, "id": "al_1",
	}, time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC))
	msg, err := buildSMTPMessage(cfg, payload)
	if err != nil {
		t.Fatal(err)
	}
	head := string(msg[:bytes.Index(msg, []byte("\r\n\r\n"))])
	if strings.Contains(head, "\r\nBcc:") || strings.Contains(head, "\nBcc:") {
		t.Fatalf("header injection via alert summary: %q", head)
	}
	if lines := strings.Split(head, "\r\n"); len(lines) != 7 {
		t.Fatalf("unexpected header count (possible injected header): %q", head)
	}
	if !strings.Contains(head, "To: a@example.org, b@example.org") {
		t.Fatalf("missing To header: %q", head)
	}
	if !strings.Contains(head, "Subject: ") || !strings.Contains(head, "From: ops@example.com") {
		t.Fatalf("missing standard headers: %q", head)
	}
}
