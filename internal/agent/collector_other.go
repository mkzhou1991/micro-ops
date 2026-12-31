//go:build !linux

package agent

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

func (c *Collector) collectLocked() (string, error) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "micromgr_agent_info{version=%q} 1\n", c.Version)
	// Portable fallback so developer laptops can exercise the full agent-proxy
	// path; production targets are Linux and use collector_linux.go.
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	memPct := 0.0
	if ms.Sys > 0 {
		memPct = float64(ms.Alloc) / float64(ms.Sys) * 100
	}
	fmt.Fprintf(&sb, "micromgr_cpu_usage_percent %.4f\n", 1.0)
	fmt.Fprintf(&sb, "micromgr_load1 0\nmicromgr_load5 0\nmicromgr_load15 0\n")
	fmt.Fprintf(&sb, "micromgr_memory_used_percent %.4f\n", memPct)
	fmt.Fprintf(&sb, "micromgr_memory_available_bytes %d\n", ms.Sys-ms.Alloc)
	fmt.Fprintf(&sb, "micromgr_swap_used_percent 0\n")
	fmt.Fprintf(&sb, "micromgr_filesystem_used_percent{device=\"local\",mountpoint=\"C:\"} 12.5\n")
	fmt.Fprintf(&sb, "micromgr_filesystem_inode_used_percent{device=\"local\",mountpoint=\"C:\"} 2.0\n")
	fmt.Fprintf(&sb, "micromgr_network_receive_bytes_per_second{nic=\"eth0\"} 1024\n")
	fmt.Fprintf(&sb, "micromgr_network_transmit_bytes_per_second{nic=\"eth0\"} 512\n")
	fmt.Fprintf(&sb, "micromgr_network_receive_packets_per_second{nic=\"eth0\"} 10\n")
	fmt.Fprintf(&sb, "micromgr_network_transmit_packets_per_second{nic=\"eth0\"} 5\n")
	fmt.Fprintf(&sb, "micromgr_network_receive_errors_per_second{nic=\"eth0\"} 0\n")
	fmt.Fprintf(&sb, "micromgr_network_transmit_errors_per_second{nic=\"eth0\"} 0\n")
	fmt.Fprintf(&sb, "micromgr_tcp_connections{state=\"LISTEN\"} 1\n")
	fmt.Fprintf(&sb, "micromgr_uptime_seconds %d\n", int64(time.Since(processStart).Seconds()))
	fmt.Fprintf(&sb, "micromgr_procs_running 1\n")
	return sb.String(), nil
}

var processStart = time.Now()

func collectHostInfo(version string) HostInfo {
	hostname, _ := os.Hostname()
	var ips []string
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.IsLoopback() {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				ips = append(ips, v4.String())
			}
		}
	}
	return HostInfo{
		Hostname: hostname, OS: runtime.GOOS, Kernel: "", Arch: runtime.GOARCH,
		CPUCores: int32(runtime.NumCPU()), IPAddresses: ips, AgentVersion: version,
		CapabilitiesJSON: `{"systemd":false,"journald":false,"docker":false,"nftables":false,"procfs":false}`,
	}
}
