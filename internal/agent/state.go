package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type State struct {
	Server        string `json:"server"`
	ServerName    string `json:"server_name,omitempty"`
	HostID        string `json:"host_id"`
	Hostname      string `json:"hostname"`
	CACertPEM     string `json:"ca_cert_pem"`
	ClientCertPEM string `json:"client_cert_pem"`
	ClientKeyPEM  string `json:"client_key_pem"`
	CertNotAfter  int64  `json:"cert_not_after"`
}

func statePath(dataDir string) string { return filepath.Join(dataDir, "agent.json") }

func LoadState(dataDir string) (*State, error) {
	raw, err := os.ReadFile(statePath(dataDir))
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	if st.HostID == "" || st.ClientCertPEM == "" || st.ClientKeyPEM == "" || st.CACertPEM == "" {
		return nil, errors.New("incomplete agent state file")
	}
	return &st, nil
}

func SaveState(dataDir string, st *State) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	path := statePath(dataDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
