package vmetrics

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

// Backend identifies which Prometheus-compatible time-series store is used.
// Both backends share the query API; ingestion differs (VictoriaMetrics native
// JSONL import vs Prometheus remote write).
type Backend string

const (
	BackendAuto            Backend = "auto"
	BackendPrometheus      Backend = "prometheus"
	BackendVictoriaMetrics Backend = "victoriametrics"
)

// NormalizeBackend maps configuration aliases to a canonical backend name.
func NormalizeBackend(raw string) Backend {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return BackendAuto
	case "prometheus", "prom":
		return BackendPrometheus
	case "victoriametrics", "vm":
		return BackendVictoriaMetrics
	default:
		return BackendAuto
	}
}

type Client struct {
	BaseURL string
	HTTP    *http.Client
	kind    Backend

	mu       sync.Mutex
	resolved Backend
}

// New keeps the historical default (VictoriaMetrics) for existing callers.
func New(baseURL string) *Client {
	return NewWithBackend(string(BackendVictoriaMetrics), baseURL)
}

// NewWithBackend builds a client for an explicit backend or "auto".
func NewWithBackend(kind, baseURL string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 20 * time.Second},
		kind:    NormalizeBackend(kind),
	}
}

// ConfiguredBackend returns the configured backend name.
func (c *Client) ConfiguredBackend() string {
	if c == nil || c.kind == "" {
		return string(BackendVictoriaMetrics)
	}
	return string(c.kind)
}

// BackendName returns the resolved backend when known, otherwise the configured
// name. It never performs network I/O.
func (c *Client) BackendName() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.resolved != "" && c.resolved != BackendAuto {
		return string(c.resolved)
	}
	return c.ConfiguredBackend()
}

func (c *Client) setResolved(k Backend) {
	c.mu.Lock()
	c.resolved = k
	c.mu.Unlock()
}

func (c *Client) probeHealth(ctx context.Context, path string) error {
	if c == nil || c.BaseURL == "" {
		return errors.New("metrics store URL not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("health status %d for %s", resp.StatusCode, path)
	}
	return nil
}

// resolveKind determines which backend serves BaseURL. Explicit backends are
// returned as-is; auto mode probes Prometheus (/-/healthy) first, then
// VictoriaMetrics (/health), and caches the result.
func (c *Client) resolveKind(ctx context.Context) (Backend, error) {
	if c == nil || c.BaseURL == "" {
		return BackendAuto, errors.New("metrics store URL not configured")
	}
	if c.kind != "" && c.kind != BackendAuto {
		return c.kind, nil
	}
	c.mu.Lock()
	if c.resolved != "" && c.resolved != BackendAuto {
		k := c.resolved
		c.mu.Unlock()
		return k, nil
	}
	c.mu.Unlock()
	if err := c.probeHealth(ctx, "/-/healthy"); err == nil {
		c.setResolved(BackendPrometheus)
		return BackendPrometheus, nil
	}
	if err := c.probeHealth(ctx, "/health"); err == nil {
		c.setResolved(BackendVictoriaMetrics)
		return BackendVictoriaMetrics, nil
	}
	return BackendAuto, errors.New("metrics store unreachable: neither Prometheus /-/healthy nor VictoriaMetrics /health responded")
}

func (c *Client) Health(ctx context.Context) error {
	if c == nil || c.BaseURL == "" {
		return errors.New("metrics store URL not configured")
	}
	kind, err := c.resolveKind(ctx)
	if err != nil {
		return err
	}
	path := "/health"
	if kind == BackendPrometheus {
		path = "/-/healthy"
	}
	if err := c.probeHealth(ctx, path); err != nil {
		return fmt.Errorf("%s health check: %w", kind, err)
	}
	return nil
}

// ResolveBackend returns the concrete backend, performing the auto-detection
// health probe when necessary.
func (c *Client) ResolveBackend(ctx context.Context) (string, error) {
	kind, err := c.resolveKind(ctx)
	if err != nil {
		return "", err
	}
	return string(kind), nil
}

// Import writes samples as VictoriaMetrics import JSONL. host_id and
// host_name are injected by the control plane and override any agent labels.
func (c *Client) Import(ctx context.Context, hostID, hostName string, samples []metrics.Sample, ts time.Time) error {
	if len(samples) == 0 {
		return nil
	}
	if c == nil || c.BaseURL == "" {
		return errors.New("metrics store URL not configured")
	}
	kind, err := c.resolveKind(ctx)
	if err != nil {
		return err
	}
	if kind == BackendPrometheus {
		return c.importPrometheus(ctx, hostID, hostName, samples, ts)
	}
	return c.importVictoriaMetrics(ctx, hostID, hostName, samples, ts)
}

func (c *Client) importPrometheus(ctx context.Context, hostID, hostName string, samples []metrics.Sample, ts time.Time) error {
	raw, err := EncodeWriteRequest(hostID, hostName, samples, ts)
	if err != nil {
		return err
	}
	body := SnappyEncodeLiteral(raw)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/write", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "snappy")
	req.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	req.Header.Set("User-Agent", "micromgr-control-plane")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("prometheus remote write status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

func (c *Client) importVictoriaMetrics(ctx context.Context, hostID, hostName string, samples []metrics.Sample, ts time.Time) error {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, s := range samples {
		labels := map[string]string{"__name__": s.Name, "host_id": hostID, "host_name": hostName, "instance": hostName}
		for k, v := range s.Labels {
			if k == "__name__" || k == "host_id" || k == "host_name" || k == "instance" {
				continue
			}
			labels[k] = v
		}
		line := map[string]any{
			"metric":     labels,
			"values":     []float64{s.Value},
			"timestamps": []int64{ts.UnixMilli()},
		}
		if err := enc.Encode(line); err != nil {
			return err
		}
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(buf.Bytes()); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/api/v1/import", &gz)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("victoriametrics import status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

type Point struct {
	TS    float64 `json:"ts"`
	Value float64 `json:"value"`
}

type Series struct {
	Metric map[string]string `json:"metric"`
	Points []Point           `json:"points"`
}

type queryResponse struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Values [][]any           `json:"values"`
			Value  []any             `json:"value"`
		} `json:"result"`
	} `json:"data"`
}

func parseResult(r *queryResponse) ([]Series, error) {
	if r.Status != "success" {
		return nil, fmt.Errorf("victoriametrics query: %s", r.Error)
	}
	out := make([]Series, 0, len(r.Data.Result))
	for _, item := range r.Data.Result {
		s := Series{Metric: item.Metric}
		for _, pair := range item.Values {
			if len(pair) != 2 {
				continue
			}
			ts, err1 := strconv.ParseFloat(fmt.Sprint(pair[0]), 64)
			val, err2 := strconv.ParseFloat(fmt.Sprint(pair[1]), 64)
			if err1 == nil && err2 == nil {
				s.Points = append(s.Points, Point{TS: ts, Value: val})
			}
		}
		if len(item.Value) == 2 {
			ts, err1 := strconv.ParseFloat(fmt.Sprint(item.Value[0]), 64)
			val, err2 := strconv.ParseFloat(fmt.Sprint(item.Value[1]), 64)
			if err1 == nil && err2 == nil {
				s.Points = append(s.Points, Point{TS: ts, Value: val})
			}
		}
		out = append(out, s)
	}
	return out, nil
}

func (c *Client) QueryRange(ctx context.Context, query string, start, end time.Time, step time.Duration) ([]Series, error) {
	if c == nil || c.BaseURL == "" {
		return nil, errors.New("metrics store URL not configured")
	}
	q := url.Values{}
	q.Set("query", query)
	q.Set("start", strconv.FormatInt(start.Unix(), 10))
	q.Set("end", strconv.FormatInt(end.Unix(), 10))
	if step < time.Second {
		step = time.Second
	}
	q.Set("step", strconv.FormatInt(int64(step.Seconds()), 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/query_range?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("victoriametrics query status %d: %s", resp.StatusCode, string(body))
	}
	var parsed queryResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024*1024)).Decode(&parsed); err != nil {
		return nil, err
	}
	return parseResult(&parsed)
}

func (c *Client) Query(ctx context.Context, query string, at time.Time) ([]Series, error) {
	if c == nil || c.BaseURL == "" {
		return nil, errors.New("metrics store URL not configured")
	}
	q := url.Values{}
	q.Set("query", query)
	q.Set("time", strconv.FormatInt(at.Unix(), 10))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/v1/query?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("victoriametrics query status %d: %s", resp.StatusCode, string(body))
	}
	var parsed queryResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&parsed); err != nil {
		return nil, err
	}
	return parseResult(&parsed)
}
