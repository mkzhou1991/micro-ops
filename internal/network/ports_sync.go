package network

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/ids"
)

// PortObs is one listening port reported by a collector.
type PortObs struct {
	Proto       string
	BindAddr    string
	Port        int
	PID         int
	ProcessName string
	ContainerID string
}

// PortRow is the subset of config.host_ports needed to plan a sync.
type PortRow struct {
	ID             string
	HostID         string
	Proto          string
	BindAddr       string
	Port           int
	PID            int
	ProcessName    string
	ContainerID    string
	Exposed        bool
	Present        bool
	Baseline       bool
	BaselineReason string
}

// PortUpsert is a row to insert or update (keeping its existing id, baseline
// flag and first_seen_at when the row already exists).
type PortUpsert struct {
	ID          string
	HostID      string
	Proto       string
	BindAddr    string
	Port        int
	PID         int
	ProcessName string
	ContainerID string
	Exposed     bool
	New         bool
	FirstSeenAt time.Time
}

// PortPlan is the pure result of comparing one host's existing rows with a new
// snapshot: rows to upsert (present=true), rows to mark missing (present=false)
// and the newly discovered rows (which receive an "added" baseline event).
type PortPlan struct {
	HostID  string
	Upserts []PortUpsert
	Missing []PortRow
	Added   []PortUpsert
	Now     time.Time
}

func normalizePortProto(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "":
		return "tcp"
	case "tcp6":
		return "tcp"
	case "udp6":
		return "udp"
	case "sctp6":
		return "sctp"
	}
	return p
}

func normalizeBindAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "0.0.0.0"
	}
	if c := canonicalIP(s); c != "" {
		return c
	}
	return s
}

// portBindExposed marks a listener exposed unless it is bound to a loopback
// address (127.0.0.0/8 or ::1). Unknown bind strings are treated as exposed.
func portBindExposed(bind string) bool {
	ip := net.ParseIP(strings.TrimSpace(bind))
	if ip == nil {
		return true
	}
	return !ip.IsLoopback()
}

func normalizePortObs(o PortObs) (PortObs, bool) {
	o.Proto = normalizePortProto(o.Proto)
	o.BindAddr = normalizeBindAddr(o.BindAddr)
	if o.Port < 1 || o.Port > 65535 {
		return o, false
	}
	if o.PID < 0 {
		o.PID = 0
	}
	o.ProcessName = truncateRunes(strings.TrimSpace(o.ProcessName), 128)
	o.ContainerID = truncateRunes(strings.TrimSpace(o.ContainerID), 80)
	return o, true
}

func portKeyString(proto, bind string, port int) string {
	return fmt.Sprintf("%s|%s|%d", proto, bind, port)
}

// PlanPortSync computes the host_ports upsert plan for one host snapshot.
//
//   - Existing rows keep id, baseline flag, baseline metadata and first_seen_at.
//   - New ports get a fresh pt_* id (via newID), first_seen_at=now, baseline=false.
//   - Existing present rows absent from the snapshot are listed in Missing so
//     the caller can flip present=false and emit baseline_removed events.
//   - The plan never enables baseline or changes ACL policies.
func PlanPortSync(hostID string, existing []PortRow, snapshot []PortObs, now time.Time, newID func() string) PortPlan {
	if newID == nil {
		newID = func() string { return ids.New("pt") }
	}
	now = now.UTC()
	plan := PortPlan{HostID: hostID, Now: now, Upserts: []PortUpsert{}, Missing: []PortRow{}, Added: []PortUpsert{}}

	byExact := make(map[string]PortRow, len(existing))
	byNorm := make(map[string]PortRow, len(existing))
	for _, row := range existing {
		byExact[portKeyString(row.Proto, row.BindAddr, row.Port)] = row
		normKey := portKeyString(normalizePortProto(row.Proto), normalizeBindAddr(row.BindAddr), row.Port)
		if _, exists := byNorm[normKey]; !exists {
			byNorm[normKey] = row
		}
	}
	matched := make(map[string]bool, len(existing))
	seen := make(map[string]bool, len(snapshot))
	for _, raw := range snapshot {
		obs, ok := normalizePortObs(raw)
		if !ok {
			continue
		}
		key := portKeyString(obs.Proto, obs.BindAddr, obs.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		row, found := byExact[key]
		if !found {
			row, found = byNorm[key]
		}
		if found {
			if matched[row.ID] {
				continue
			}
			matched[row.ID] = true
			// Keep the stored key columns so the ON CONFLICT target matches.
			plan.Upserts = append(plan.Upserts, PortUpsert{
				ID: row.ID, HostID: hostID,
				Proto: row.Proto, BindAddr: row.BindAddr, Port: row.Port,
				PID: obs.PID, ProcessName: obs.ProcessName, ContainerID: obs.ContainerID,
				Exposed: portBindExposed(normalizeBindAddr(obs.BindAddr)),
				New:     false, FirstSeenAt: now,
			})
			continue
		}
		up := PortUpsert{
			ID: newID(), HostID: hostID,
			Proto: obs.Proto, BindAddr: obs.BindAddr, Port: obs.Port,
			PID: obs.PID, ProcessName: obs.ProcessName, ContainerID: obs.ContainerID,
			Exposed: portBindExposed(obs.BindAddr),
			New:     true, FirstSeenAt: now,
		}
		plan.Upserts = append(plan.Upserts, up)
		plan.Added = append(plan.Added, up)
	}
	for _, row := range existing {
		if matched[row.ID] {
			continue
		}
		if row.Present {
			plan.Missing = append(plan.Missing, row)
		}
	}
	return plan
}

type portWire struct {
	Proto       string  `json:"proto"`
	BindAddr    string  `json:"bind_addr"`
	Port        flexInt `json:"port"`
	PID         flexInt `json:"pid"`
	ProcessName string  `json:"process_name"`
	ContainerID string  `json:"container_id"`
}

type portEnvelope struct {
	Ports *[]json.RawMessage `json:"ports"`
}

// parsePortsPayload parses {ports:[...]} (helper/simulator format) or a bare
// port array. A missing ports field is an error so the caller keeps the last
// known presence instead of marking every port missing.
func parsePortsPayload(raw json.RawMessage) ([]PortObs, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, fmt.Errorf("empty ports payload")
	}
	var items []json.RawMessage
	if trimmed[0] == '[' {
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, fmt.Errorf("decode ports array: %w", err)
		}
	} else {
		var env portEnvelope
		if err := json.Unmarshal([]byte(trimmed), &env); err != nil {
			return nil, fmt.Errorf("decode ports envelope: %w", err)
		}
		if env.Ports == nil {
			return nil, fmt.Errorf("ports field missing")
		}
		items = *env.Ports
	}
	out := make([]PortObs, 0, len(items))
	invalid := 0
	for _, item := range items {
		var w portWire
		if err := json.Unmarshal(item, &w); err != nil {
			invalid++
			continue
		}
		obs, ok := normalizePortObs(PortObs{
			Proto: w.Proto, BindAddr: w.BindAddr, Port: int(w.Port),
			PID: int(w.PID), ProcessName: w.ProcessName, ContainerID: w.ContainerID,
		})
		if !ok {
			invalid++
			continue
		}
		out = append(out, obs)
	}
	if len(items) > 0 && len(out) == 0 {
		return nil, fmt.Errorf("no valid ports in payload (%d invalid)", invalid)
	}
	return out, nil
}
