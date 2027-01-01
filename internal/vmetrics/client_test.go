package vmetrics

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

func TestPrometheusImportAndHealth(t *testing.T) {
	var writes, health atomic.Int32
	var gotEncoding, gotVersion, gotContentType string
	var bodyLen int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/healthy":
			health.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Prometheus Server is Healthy.\n"))
		case "/api/v1/write":
			writes.Add(1)
			gotEncoding = r.Header.Get("Content-Encoding")
			gotVersion = r.Header.Get("X-Prometheus-Remote-Write-Version")
			gotContentType = r.Header.Get("Content-Type")
			b, _ := io.ReadAll(r.Body)
			bodyLen = len(b)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := NewWithBackend("auto", srv.URL)
	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.BackendName() != "prometheus" {
		t.Fatalf("backend = %s", c.BackendName())
	}
	err := c.Import(context.Background(), "h1", "host-1", []metrics.Sample{
		{Name: "node_load1", Value: 0.5},
		{Name: "node_cpu_usage_percent", Labels: map[string]string{"cpu": "0"}, Value: 12},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if writes.Load() != 1 || bodyLen == 0 {
		t.Fatalf("writes=%d bodyLen=%d", writes.Load(), bodyLen)
	}
	if gotEncoding != "snappy" || gotVersion != "0.1.0" || !strings.Contains(gotContentType, "x-protobuf") {
		t.Fatalf("headers: encoding=%q version=%q content-type=%q", gotEncoding, gotVersion, gotContentType)
	}
	if health.Load() < 1 {
		t.Fatal("prometheus health endpoint not used")
	}
}

func TestVictoriaMetricsImportAndHealth(t *testing.T) {
	var imported bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/-/healthy":
			http.NotFound(w, r)
		case "/health":
			_, _ = w.Write([]byte("OK"))
		case "/api/v1/import":
			imported = true
			if r.Header.Get("Content-Encoding") != "gzip" {
				t.Errorf("expected gzip import, got %q", r.Header.Get("Content-Encoding"))
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := NewWithBackend("auto", srv.URL)
	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c.BackendName() != "victoriametrics" {
		t.Fatalf("backend = %s", c.BackendName())
	}
	if err := c.Import(context.Background(), "h1", "host-1", []metrics.Sample{{Name: "node_load1", Value: 1}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !imported {
		t.Fatal("legacy import not used for VictoriaMetrics")
	}
}

func TestQueryRangeParsesPrometheusResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/query_range" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("step") != "300" {
			t.Errorf("step = %q", r.URL.Query().Get("step"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "matrix",
				"result": []map[string]any{{
					"metric": map[string]string{"host_id": "h1", "host_name": "host-1", "__name__": "node_load1"},
					"values": [][]any{{1767225600, "1.5"}, {1767225900, "NaN"}},
				}},
			},
		})
	}))
	defer srv.Close()
	c := NewWithBackend("prometheus", srv.URL)
	series, err := c.QueryRange(context.Background(), `node_load1{host_id="h1"}`, time.Unix(1767225600, 0), time.Unix(1767229200, 0), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(series) != 1 || len(series[0].Points) != 2 || series[0].Points[0].Value != 1.5 {
		t.Fatalf("unexpected series: %+v", series)
	}
}

func TestHealthUnreachableAuto(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	c := NewWithBackend("auto", srv.URL)
	if err := c.Health(context.Background()); err == nil {
		t.Fatal("expected health error")
	}
}
