package helper

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Policy is the host-local allowlist controlled by the root-owned helper. The
// control plane's permissions and capabilities are ANDed with this policy.
type Policy struct {
	AllowServiceManage   bool     `json:"allow_service_manage"`
	AllowContainerManage bool     `json:"allow_container_manage"`
	AllowCleanup         bool     `json:"allow_cleanup"`
	AllowProcessSignal   bool     `json:"allow_process_signal"`
	AllowPortACL         bool     `json:"allow_port_acl"`
	AllowTerminal        bool     `json:"allow_terminal"`
	AllowedUnits         []string `json:"allowed_units"`
	TerminalUsers        []string `json:"terminal_users"`
	AgentUID             int      `json:"agent_uid"`
	DockerSocket         string   `json:"docker_socket"`
	PolicyPath           string   `json:"-"`
	SocketPath           string   `json:"-"`
}

func DefaultPolicy() Policy {
	return Policy{
		AllowedUnits:  []string{"nginx.service", "docker.service", "postgresql.service", "redis.service"},
		TerminalUsers: []string{},
		AgentUID:      0,
		DockerSocket:  "/var/run/docker.sock",
	}
}

func LoadPolicy(path string) (Policy, error) {
	p := DefaultPolicy()
	if path == "" {
		return p, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return p, nil
		}
		return p, fmt.Errorf("read policy: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("parse policy JSON: %w", err)
	}
	if p.AgentUID < 0 {
		return p, errors.New("agent_uid must be >= 0")
	}
	return p, nil
}

func (p Policy) unitAllowed(unit string) bool {
	if len(p.AllowedUnits) == 0 {
		return false
	}
	for _, allowed := range p.AllowedUnits {
		if unit == allowed {
			return true
		}
	}
	return false
}

func (p Policy) terminalUserAllowed(user string) bool {
	for _, u := range p.TerminalUsers {
		if u == user {
			return true
		}
	}
	return false
}

func (p Policy) canonicalJSON() string {
	raw, _ := json.Marshal(p)
	return string(raw)
}
