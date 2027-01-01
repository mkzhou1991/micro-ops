package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

type HostInfo struct {
	Hostname         string   `json:"hostname"`
	OS               string   `json:"os"`
	Kernel           string   `json:"kernel"`
	Arch             string   `json:"arch"`
	CPUModel         string   `json:"cpu_model"`
	CPUCores         int32    `json:"cpu_cores"`
	MemBytes         int64    `json:"mem_bytes"`
	IPAddresses      []string `json:"ip_addresses"`
	AgentVersion     string   `json:"agent_version"`
	BootID           string   `json:"boot_id"`
	CapabilitiesJSON string   `json:"capabilities_json"`
}

// Collector collects one coherent Prometheus-text sample set per call.
type Collector struct {
	Version  string
	Hostname string
}

type cpuTimes struct {
	total, idle                 float64
	user, system, iowait, steal float64
}

type netCounters struct {
	rxBytes, txBytes, rxPackets, txPackets, rxErrors, txErrors, rxDrops, txDrops float64
}

type diskSample struct {
	Name             string
	Device           string
	Mountpoint       string
	FSType           string
	UsedPercent      float64
	InodeUsedPercent float64
	SizeBytes        float64
	AvailBytes       float64
	FreeBytes        float64
	Files            float64
	FilesFree        float64
	ReadOnly         bool
}

func sanitizeLabelString(s string, max int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\"", "_")
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func fileSHA256(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func DefaultStateDir() string {
	if v := os.Getenv("MICROMGR_AGENT_DATA_DIR"); v != "" {
		return v
	}
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, "micromgr-agent")
	}
	return "./agent-data"
}
