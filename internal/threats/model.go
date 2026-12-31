package threats

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// PortInfo is the same-host port metadata joined onto a threat.
type PortInfo struct {
	Port     int    `json:"port"`
	Proto    string `json:"proto"`
	BindAddr string `json:"bind_addr"`
}

// HostSummary is the host digest returned only on the threat detail endpoint.
type HostSummary struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	GroupName string `json:"group_name,omitempty"`
}

// Threat is the API representation of a config.threat_alerts row.
//
// indicators_json / evidence_json / advice_json are returned as raw read-only
// JSON arrays. indicators / evidence / advice are compatibility aliases for the
// current web UI (advice is advice_json's string items joined by newline).
type Threat struct {
	ID              string          `json:"id"`
	TS              time.Time       `json:"ts"`
	Severity        string          `json:"severity"`
	Type            string          `json:"type"`
	Title           string          `json:"title"`
	HostID          string          `json:"host_id"`
	HostName        string          `json:"host_name"`
	Status          string          `json:"status"`
	Source          string          `json:"source"`
	Confidence      int             `json:"confidence"`
	Intel           string          `json:"intel"`
	Description     string          `json:"description"`
	IndicatorsJSON  json.RawMessage `json:"indicators_json"`
	EvidenceJSON    json.RawMessage `json:"evidence_json"`
	AdviceJSON      json.RawMessage `json:"advice_json"`
	Indicators      json.RawMessage `json:"indicators"`
	Evidence        json.RawMessage `json:"evidence"`
	Advice          string          `json:"advice"`
	RelatedPort     *string         `json:"related_port"`
	RelatedPortInfo *PortInfo       `json:"related_port_info"`
	AckBy           *string         `json:"ack_by"`
	AckAt           *time.Time      `json:"ack_at"`
	FPReason        string          `json:"fp_reason"`
	FPBy            *string         `json:"fp_by"`
	FPAt            *time.Time      `json:"fp_at"`
	IntelSyncID     *string         `json:"intel_sync_id"`
	Host            *HostSummary    `json:"host,omitempty"`
}

// threatColumns is the shared SELECT list (25 columns) for list/detail/load.
// The related port is forced to NULL unless host_ports belongs to the same
// host as the threat: the LEFT JOIN below carries `hp.host_id = t.host_id`,
// and the CASE only surfaces t.related_port when that join matched.
const threatColumns = `t.id, t.ts, t.severity, t.type, t.title, t.host_id, COALESCE(h.name, ''),
	t.status, t.source, t.confidence, t.intel, t.description,
	t.indicators_json, t.evidence_json, t.advice_json,
	CASE WHEN hp.id IS NOT NULL THEN t.related_port ELSE NULL END,
	hp.port, hp.proto, hp.bind_addr,
	t.ack_by, t.ack_at, t.fp_reason, t.fp_by, t.fp_at, t.intel_sync_id`

// threatFrom is the shared FROM clause matching threatColumns. hp is only
// joined when the port exists AND belongs to the threat's host.
const threatFrom = ` FROM config.threat_alerts t
	JOIN config.hosts h ON h.id = t.host_id
	LEFT JOIN config.host_ports hp ON hp.id = t.related_port AND hp.host_id = t.host_id`

// scanThreat scans threatColumns (plus optional extra destinations) into a
// Threat and normalizes JSON arrays and same-host port metadata.
func scanThreat(row pgx.Row, extra ...any) (*Threat, error) {
	var (
		t                        Threat
		indicators, evidence, ad []byte
		relatedPort              *string
		port                     *int
		proto, bindAddr          *string
	)
	dest := []any{
		&t.ID, &t.TS, &t.Severity, &t.Type, &t.Title, &t.HostID, &t.HostName,
		&t.Status, &t.Source, &t.Confidence, &t.Intel, &t.Description,
		&indicators, &evidence, &ad,
		&relatedPort, &port, &proto, &bindAddr,
		&t.AckBy, &t.AckAt, &t.FPReason, &t.FPBy, &t.FPAt, &t.IntelSyncID,
	}
	dest = append(dest, extra...)
	if err := row.Scan(dest...); err != nil {
		return nil, err
	}
	t.IndicatorsJSON = normalizeRawArray(indicators)
	t.EvidenceJSON = normalizeRawArray(evidence)
	t.AdviceJSON = normalizeRawArray(ad)
	t.Indicators = t.IndicatorsJSON
	t.Evidence = t.EvidenceJSON
	t.Advice = adviceText(t.AdviceJSON)
	if relatedPort != nil && port != nil {
		t.RelatedPort = relatedPort
		info := &PortInfo{Port: *port}
		if proto != nil {
			info.Proto = *proto
		}
		if bindAddr != nil {
			info.BindAddr = *bindAddr
		}
		t.RelatedPortInfo = info
	}
	return &t, nil
}

func normalizeRawArray(raw []byte) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return json.RawMessage("[]")
	}
	return json.RawMessage(append([]byte(nil), trimmed...))
}

func adviceText(raw []byte) string {
	var arr []any
	if err := json.Unmarshal(raw, &arr); err != nil {
		return ""
	}
	parts := make([]string, 0, len(arr))
	for _, v := range arr {
		if s, ok := v.(string); ok {
			parts = append(parts, s)
			continue
		}
		if b, err := json.Marshal(v); err == nil {
			parts = append(parts, string(b))
		}
	}
	return strings.Join(parts, "\n")
}
