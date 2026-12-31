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
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

type Client struct {
	BaseURL string
	HTTP    *http.Client
}

func New(baseURL string) *Client {
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 15 * time.Second}}
}

func (c *Client) Health(ctx context.Context) error {
	if c == nil || c.BaseURL == "" {
		return errors.New("VictoriaMetrics URL not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/health", nil)
	if err != nil {
		return err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("victoriametrics health status %d", resp.StatusCode)
	}
	return nil
}

// Import writes samples as VictoriaMetrics import JSONL. host_id and
// host_name are injected by the control plane and override any agent labels.
func (c *Client) Import(ctx context.Context, hostID, hostName string, samples []metrics.Sample, ts time.Time) error {
	if len(samples) == 0 {
		return nil
	}
	if c == nil || c.BaseURL == "" {
		return errors.New("VictoriaMetrics URL not configured")
	}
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
		return nil, errors.New("VictoriaMetrics URL not configured")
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
		return nil, errors.New("VictoriaMetrics URL not configured")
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
