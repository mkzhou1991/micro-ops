package ai

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestValidateBaseURLAndEgressPolicy(t *testing.T) {
	normalized, err := ValidateBaseURL("http://127.0.0.1:11434/v1/")
	if err != nil || normalized != "http://127.0.0.1:11434/v1" {
		t.Fatalf("normalize base url failed: %q %v", normalized, err)
	}
	for _, bad := range []string{
		"ftp://127.0.0.1/v1",
		"http://user:pass@127.0.0.1/v1",
		"http://127.0.0.1/v1?x=1",
		"http://127.0.0.1/v1#frag",
		"",
		"http://",
		"http://127.0.0.1/v1 bad",
	} {
		if _, err := ValidateBaseURL(bad); err == nil {
			t.Fatalf("base_url %q should be rejected", bad)
		}
	}
	if got := NormalizeEgressClass("INTERNAL"); got != "internal" {
		t.Fatalf("egress class normalization failed: %q", got)
	}
	if got := NormalizeEgressClass(""); got != "external" {
		t.Fatalf("missing egress class must default external")
	}
	if got := NormalizeEgressClass("whatever"); got != "external" {
		t.Fatalf("unknown egress class must default external")
	}

	ctx := context.Background()
	disabled := Settings{LocalDiagnosticsEnabled: true, ExternalEgressEnabled: false}
	enabled := Settings{LocalDiagnosticsEnabled: true, ExternalEgressEnabled: true}

	internalCases := []struct {
		url     string
		allowed bool
	}{
		{"http://127.0.0.1:11434/v1", true},
		{"http://10.1.2.3:11434", true},
		{"http://192.168.1.10:8000", true},
		{"http://[::1]:11434", true},
		{"http://169.254.169.254/latest/meta-data", false},
		{"http://169.254.170.2", false},
		{"http://100.100.100.200", false},
		{"http://[fe80::1]:11434", false},
		{"http://[fd00:ec2::254]", false},
		{"http://metadata.google.internal", false},
		{"http://metadata", false},
		{"http://instance-data", false},
		{"http://user:pass@127.0.0.1:11434", false},
		{"ftp://127.0.0.1:11434", false},
	}
	for _, tc := range internalCases {
		_, err := ValidateProviderEndpoint(ctx, disabled, Provider{BaseURL: tc.url, EgressClass: "internal"})
		if tc.allowed && err != nil {
			t.Fatalf("internal %s should be allowed: %v", tc.url, err)
		}
		if !tc.allowed && err == nil {
			t.Fatalf("internal %s should be blocked", tc.url)
		}
	}

	// External requires explicit external egress enabled and blocks private/loopback.
	if _, err := ValidateProviderEndpoint(ctx, disabled, Provider{BaseURL: "https://93.184.216.34/v1", EgressClass: "external"}); egressErrorCode(err) != "external_egress_disabled" {
		t.Fatalf("external provider must be blocked when egress disabled, got %v", err)
	}
	if _, err := ValidateProviderEndpoint(ctx, disabled, Provider{BaseURL: "https://93.184.216.34/v1", EgressClass: "unknown"}); egressErrorCode(err) != "external_egress_disabled" {
		t.Fatalf("unknown egress class must be treated as external")
	}
	if _, err := ValidateProviderEndpoint(ctx, enabled, Provider{BaseURL: "https://93.184.216.34/v1", EgressClass: "external"}); err != nil {
		t.Fatalf("public external provider should be allowed: %v", err)
	}
	for _, blocked := range []string{"http://127.0.0.1:8080", "http://10.0.0.5:11434", "http://169.254.169.254", "http://[::1]:80"} {
		if _, err := ValidateProviderEndpoint(ctx, enabled, Provider{BaseURL: blocked, EgressClass: "external"}); err == nil {
			t.Fatalf("external provider %s should be blocked by SSRF check", blocked)
		}
	}
	if !IsForbiddenInternalIP(net.ParseIP("169.254.169.254")) || IsForbiddenInternalIP(net.ParseIP("127.0.0.1")) {
		t.Fatalf("internal IP classification wrong")
	}
}

func TestProviderTestConnectionSuccessAndErrorRedaction(t *testing.T) {
	const goodKey = "sk-good-secret-123456"
	var goodHits int32
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&goodHits, 1)
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+goodKey {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"model":"mock-model","choices":[{"message":{"content":"pong"}}]}`)
	}))
	defer good.Close()

	res := testProviderConnection(context.Background(), Settings{}, Provider{
		BaseURL: good.URL + "/v1", Model: "mock-model", EgressClass: "internal", TimeoutSeconds: 5,
	}, goodKey)
	if !res.OK || res.ErrorCode != "" || res.Model != "mock-model" || res.Message != "pong" {
		t.Fatalf("provider test success wrong: %+v", res)
	}
	if atomic.LoadInt32(&goodHits) != 1 {
		t.Fatalf("expected 1 request to good provider")
	}
	if res.LatencyMS < 0 {
		t.Fatalf("latency must be non-negative")
	}

	const badKey = "sk-bad-super-secret-999"
	var badHits int32
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&badHits, 1)
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, "provider error: key=%s Authorization: Bearer raw-bearer-token-xyz", badKey)
	}))
	defer bad.Close()
	fail := testProviderConnection(context.Background(), Settings{}, Provider{
		BaseURL: bad.URL, Model: "mock-model", EgressClass: "internal", TimeoutSeconds: 5,
	}, badKey)
	if fail.OK || fail.ErrorCode != "upstream_http_error" {
		t.Fatalf("provider test failure wrong: %+v", fail)
	}
	for _, leak := range []string{badKey, "raw-bearer-token-xyz", "sk-bad"} {
		if strings.Contains(fail.Message, leak) {
			t.Fatalf("provider test error leaked %q: %s", leak, fail.Message)
		}
	}
	if atomic.LoadInt32(&badHits) != 1 {
		t.Fatalf("expected 1 request to bad provider")
	}

	// External egress disabled must fail before any network request.
	var blockedHits int32
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&blockedHits, 1)
	}))
	defer blocked.Close()
	blockedRes := testProviderConnection(context.Background(), Settings{ExternalEgressEnabled: false}, Provider{
		BaseURL: blocked.URL, Model: "m", EgressClass: "external", TimeoutSeconds: 5,
	}, "")
	if blockedRes.OK || blockedRes.ErrorCode != "external_egress_disabled" {
		t.Fatalf("external provider should be blocked: %+v", blockedRes)
	}
	if atomic.LoadInt32(&blockedHits) != 0 {
		t.Fatalf("blocked provider must not receive any request")
	}

	// Timeout path.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer slow.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	slowRes := testProviderConnection(ctx, Settings{}, Provider{
		BaseURL: slow.URL, Model: "m", EgressClass: "internal", TimeoutSeconds: 5,
	}, "")
	if slowRes.OK || (slowRes.ErrorCode != "timeout" && slowRes.ErrorCode != "network_error") {
		t.Fatalf("timeout provider result unexpected: %+v", slowRes)
	}
}

func TestProviderRedirectPolicy(t *testing.T) {
	var crossHits int32
	var serverB *httptest.Server
	serverB = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&crossHits, 1)
		fmt.Fprint(w, "from-b")
	}))
	defer serverB.Close()
	serverA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			fmt.Fprint(w, "same-host-ok")
		case "/cross":
			http.Redirect(w, r, serverB.URL+"/x", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer serverA.Close()
	client, _, err := NewProviderHTTPClient(context.Background(), Settings{}, Provider{
		BaseURL: serverA.URL, EgressClass: "internal",
	}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(serverA.URL + "/same")
	if err != nil {
		t.Fatalf("same-host redirect should be followed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-host final status = %d", resp.StatusCode)
	}
	if _, err := client.Get(serverA.URL + "/cross"); err == nil {
		t.Fatalf("redirect to a different host/port must be rejected")
	}
	if atomic.LoadInt32(&crossHits) != 0 {
		t.Fatalf("redirect target server must not be contacted")
	}
}

func TestStreamChatParsingToolCallsAndRetry(t *testing.T) {
	var mode atomic.Int32
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			http.NotFound(w, r)
			return
		}
		n := hits.Add(1)
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"model\":\"mock\",\"choices\":[{\"delta\":{\"content\":\"你好\"}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_\",\"arguments\":\"{\\\"host_id\\\":\"}}]}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"host\",\"arguments\":\"\\\"h_1\\\"}\"}}]}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}]}\n\n")
			fmt.Fprint(w, "data: {\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":7,\"total_tokens\":18}}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		case 1:
			if n == 1 {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, "temporary error sk-secret-leak")
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
			fmt.Fprint(w, "data: [DONE]\n\n")
		case 2:
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "always fails Bearer secret-token-abc sk-abcd1234")
		}
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	client := newInternalHTTPClient(5*time.Second, u.Host)
	ctx := context.Background()

	// 1) Streaming content + fragmented tool_calls + usage.
	var deltas []string
	res, err := callChatWithRetry(ctx, client, server.URL, "", "mock-model",
		[]apiMessage{{Role: "user", Content: "hi"}}, nil, 5*time.Second, func(s string) error {
			deltas = append(deltas, s)
			return nil
		})
	if err != nil {
		t.Fatalf("stream parse failed: %v", err)
	}
	if res.Content != "你好" || strings.Join(deltas, "") != "你好" {
		t.Fatalf("content/deltas wrong: %q %v", res.Content, deltas)
	}
	if len(res.ToolCalls) != 1 || res.ToolCalls[0].Name != "get_host" || res.ToolCalls[0].Arguments != `{"host_id":"h_1"}` || res.ToolCalls[0].ID != "call_1" {
		t.Fatalf("tool_calls aggregation wrong: %+v", res.ToolCalls)
	}
	if res.Usage == nil || res.Usage.PromptTokens != 11 || res.Usage.CompletionTokens != 7 {
		t.Fatalf("usage not captured: %+v", res.Usage)
	}
	if res.FinishReason != "tool_calls" {
		t.Fatalf("finish_reason = %q", res.FinishReason)
	}
	if res.Model != "mock" {
		t.Fatalf("model = %q", res.Model)
	}

	// 2) One retry on 5xx, then success; total hits = 2.
	mode.Store(1)
	hits.Store(0)
	res, err = callChatWithRetry(ctx, client, server.URL, "", "mock-model",
		[]apiMessage{{Role: "user", Content: "hi"}}, nil, 5*time.Second, nil)
	if err != nil || res.Content != "ok" {
		t.Fatalf("retry path failed: content=%q err=%v", res.Content, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected exactly 2 upstream attempts, got %d", hits.Load())
	}

	// 3) Persistent 5xx: retried once then fails, redacted error detail.
	mode.Store(2)
	hits.Store(0)
	_, err = callChatWithRetry(ctx, client, server.URL, "", "mock-model",
		[]apiMessage{{Role: "user", Content: "hi"}}, nil, 5*time.Second, nil)
	if err == nil {
		t.Fatalf("persistent 500 should return error")
	}
	var ue *upstreamError
	if !errors.As(err, &ue) || ue.StatusCode != http.StatusInternalServerError || !ue.Retryable {
		t.Fatalf("unexpected upstream error: %#v", err)
	}
	if hits.Load() != 2 {
		t.Fatalf("persistent 500 should be attempted exactly twice, got %d", hits.Load())
	}
	combined := ue.Error() + " " + ue.Detail
	for _, leak := range []string{"secret-token-abc", "sk-abcd1234"} {
		if strings.Contains(combined, leak) {
			t.Fatalf("upstream error leaked %q: %s", leak, combined)
		}
	}
}

func TestToolResultBudget64KB(t *testing.T) {
	b := newToolResultBudget(totalToolResultMax)
	if totalToolResultMax != 64*1024 {
		t.Fatalf("budget constant must be 64KB")
	}
	raw := strings.Repeat(`{"x":"<script>&</script>"}`, 5000)
	total := 0
	truncatedAny := false
	for i := 0; i < 50; i++ {
		content, truncated := b.wrap("tool:get_service_logs", fmt.Sprintf("call_%d", i), raw)
		total += len(content)
		if truncated {
			truncatedAny = true
		}
		if total > totalToolResultMax {
			t.Fatalf("total wrapped tool output exceeded 64KB: %d", total)
		}
		if content != "" {
			if !strings.HasPrefix(content, `<untrusted source="tool:get_service_logs"`) && !strings.HasSuffix(content, `</untrusted>`) {
				t.Fatalf("wrapped content lost its wrapper boundaries: %q", truncateRunesEllipsis(content, 80))
			}
			if strings.Contains(content, "<script>") {
				t.Fatalf("wrapped content leaked raw script tag")
			}
		}
	}
	if total == 0 || !truncatedAny {
		t.Fatalf("expected truncated output under budget pressure: total=%d truncated=%v", total, truncatedAny)
	}
	small := newToolResultBudget(4096)
	content, truncated := small.wrap("tool:get_host", "c1", `{"data":{"name":"web-01"}}`)
	if truncated || len(content) > 4096 || !strings.Contains(content, "web-01") {
		t.Fatalf("small result should fit without truncation: %q %v", content, truncated)
	}
}
