package metrics

// MetricDef describes one metric exposed by the server UI/API. PromQL
// templates are fixed server-side; browsers only choose a metric key.
type MetricDef struct {
	Key         string  `json:"key"`
	Name        string  `json:"name"`
	Title       string  `json:"title"`
	Unit        string  `json:"unit"`
	Category    string  `json:"category"`
	Description string  `json:"description"`
	Scale       float64 `json:"scale,omitempty"`
}

var Catalog = []MetricDef{
	{Key: "cpu_percent", Name: "micromgr_cpu_usage_percent", Title: "CPU 使用率", Unit: "%", Category: "cpu", Description: "所有 CPU 核的非空闲时间占比"},
	{Key: "load1", Name: "micromgr_load1", Title: "1 分钟负载", Unit: "", Category: "cpu", Description: "系统 1 分钟平均负载"},
	{Key: "load5", Name: "micromgr_load5", Title: "5 分钟负载", Unit: "", Category: "cpu", Description: "系统 5 分钟平均负载"},
	{Key: "load15", Name: "micromgr_load15", Title: "15 分钟负载", Unit: "", Category: "cpu", Description: "系统 15 分钟平均负载"},
	{Key: "memory_percent", Name: "micromgr_memory_used_percent", Title: "内存使用率", Unit: "%", Category: "memory", Description: "已用内存占总量比例（不含 cache）"},
	{Key: "memory_available", Name: "micromgr_memory_available_bytes", Title: "可用内存", Unit: "bytes", Category: "memory", Description: "MemAvailable"},
	{Key: "swap_percent", Name: "micromgr_swap_used_percent", Title: "Swap 使用率", Unit: "%", Category: "memory", Description: "Swap 使用比例"},
	{Key: "disk_percent", Name: "micromgr_filesystem_used_percent", Title: "磁盘使用率", Unit: "%", Category: "disk", Description: "挂载点容量使用率"},
	{Key: "inode_percent", Name: "micromgr_filesystem_inode_used_percent", Title: "Inode 使用率", Unit: "%", Category: "disk", Description: "挂载点 inode 使用率"},
	{Key: "net_rx_bps", Name: "micromgr_network_receive_bytes_per_second", Title: "网络入口", Unit: "B/s", Category: "network", Description: "各网卡接收速率合计"},
	{Key: "net_tx_bps", Name: "micromgr_network_transmit_bytes_per_second", Title: "网络出口", Unit: "B/s", Category: "network", Description: "各网卡发送速率合计"},
	{Key: "net_rx_pps", Name: "micromgr_network_receive_packets_per_second", Title: "入口包速率", Unit: "pps", Category: "network", Description: "各网卡接收包速率合计"},
	{Key: "net_tx_pps", Name: "micromgr_network_transmit_packets_per_second", Title: "出口包速率", Unit: "pps", Category: "network", Description: "各网卡发送包速率合计"},
	{Key: "net_rx_errors", Name: "micromgr_network_receive_errors_per_second", Title: "入口错误", Unit: "/s", Category: "network", Description: "网卡接收错误速率"},
	{Key: "net_tx_errors", Name: "micromgr_network_transmit_errors_per_second", Title: "出口错误", Unit: "/s", Category: "network", Description: "网卡发送错误速率"},
	{Key: "tcp_connections", Name: "micromgr_tcp_connections", Title: "TCP 连接", Unit: "", Category: "network", Description: "按状态统计的 TCP 连接数"},
	{Key: "uptime_seconds", Name: "micromgr_uptime_seconds", Title: "运行时长", Unit: "s", Category: "system", Description: "系统运行时长"},
}

var catalogByName = func() map[string]MetricDef {
	m := make(map[string]MetricDef, len(Catalog))
	for _, d := range Catalog {
		m[d.Name] = d
	}
	return m
}()

func ByName(name string) (MetricDef, bool) {
	d, ok := catalogByName[name]
	return d, ok
}

// MetricKeyToName resolves a key from the catalog; if key is already a metric
// name it is accepted only when present in the catalog.
func MetricKeyToName(key string) (string, bool) {
	for _, d := range Catalog {
		if d.Key == key {
			return d.Name, true
		}
	}
	if _, ok := catalogByName[key]; ok {
		return key, true
	}
	return "", false
}

var allowedMetrics = map[string]bool{
	"micromgr_cpu_usage_percent": true, "micromgr_load1": true, "micromgr_load5": true,
	"micromgr_load15": true, "micromgr_memory_used_percent": true, "micromgr_memory_available_bytes": true,
	"micromgr_swap_used_percent": true, "micromgr_filesystem_used_percent": true,
	"micromgr_filesystem_inode_used_percent": true, "micromgr_network_receive_bytes_per_second": true,
	"micromgr_network_transmit_bytes_per_second": true, "micromgr_network_receive_errors_per_second": true,
	"micromgr_network_transmit_errors_per_second": true, "micromgr_network_receive_packets_per_second": true,
	"micromgr_network_transmit_packets_per_second": true, "micromgr_network_receive_drops_per_second": true,
	"micromgr_network_transmit_drops_per_second": true, "micromgr_tcp_connections": true,
	"micromgr_uptime_seconds": true, "micromgr_filefd_used_percent": true, "micromgr_procs_running": true,
	"micromgr_agent_info": true,
}

// ValidateAgentSamples enforces the closed metric/label allowlist for samples
// returned by an agent. host_id/host_name/instance are control-plane labels
// and are stripped from agent input.
func ValidateAgentSamples(samples []Sample) []Sample {
	out := make([]Sample, 0, len(samples))
	for _, s := range samples {
		if !allowedMetrics[s.Name] {
			continue
		}
		if len(s.Labels) > 8 {
			continue
		}
		clean := make(map[string]string, len(s.Labels))
		bad := false
		for k, v := range s.Labels {
			switch k {
			case "host_id", "host_name", "instance":
				continue
			case "device", "mountpoint", "nic", "mode", "state":
				if len(v) > 128 {
					bad = true
				}
				clean[k] = v
			default:
				bad = true
			}
		}
		if bad {
			continue
		}
		s.Labels = clean
		out = append(out, s)
	}
	return out
}
