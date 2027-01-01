package metrics

// MetricDef describes one metric exposed by the agent, UI and API. PromQL for
// the browser is always built server-side from fixed templates; browsers only
// select a catalog key, never raw PromQL.
type MetricDef struct {
	Key         string   `json:"key"`
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Unit        string   `json:"unit"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Kind        string   `json:"kind"` // gauge | counter
	Labels      []string `json:"labels,omitempty"`
	Alertable   bool     `json:"alertable"`
	Scale       float64  `json:"scale,omitempty"`
}

const (
	KindGauge   = "gauge"
	KindCounter = "counter"
)

func gauge(key, name, title, unit, category, description string, labels []string, alertable bool) MetricDef {
	return MetricDef{Key: key, Name: name, Title: title, Unit: unit, Category: category,
		Description: description, Kind: KindGauge, Labels: labels, Alertable: alertable}
}

func counter(key, name, title, unit, category, description string, labels []string) MetricDef {
	return MetricDef{Key: key, Name: name, Title: title, Unit: unit, Category: category,
		Description: description, Kind: KindCounter, Labels: labels}
}

var noLabels []string

// Catalog is the closed allowlist of metrics the control plane accepts from
// agents. Existing micromgr_* metric names are retained for compatibility;
// newly added host metrics follow node_exporter naming conventions so teams
// can reuse Prometheus knowledge and dashboards.
var Catalog = []MetricDef{
	// ----- CPU / load -----
	gauge("cpu_percent", "micromgr_cpu_usage_percent", "CPU 使用率", "%", "cpu", "所有 CPU 核的非空闲时间占比", noLabels, true),
	gauge("load1", "micromgr_load1", "1 分钟负载", "", "cpu", "系统 1 分钟平均负载", noLabels, true),
	gauge("load5", "micromgr_load5", "5 分钟负载", "", "cpu", "系统 5 分钟平均负载", noLabels, true),
	gauge("load15", "micromgr_load15", "15 分钟负载", "", "cpu", "系统 15 分钟平均负载", noLabels, true),
	gauge("cpu_mode_percent", "micromgr_cpu_mode_percent", "CPU 分模式占比", "%", "cpu", "user/system/iowait/steal 等模式占比", []string{"mode"}, false),
	gauge("cpu_core_percent", "micromgr_cpu_core_usage_percent", "单核使用率", "%", "cpu", "每个逻辑 CPU 的非空闲使用率", []string{"cpu"}, false),

	// ----- Memory / swap -----
	gauge("memory_percent", "micromgr_memory_used_percent", "内存使用率", "%", "memory", "已用内存占总量比例（不含 cache）", noLabels, true),
	gauge("memory_available", "micromgr_memory_available_bytes", "可用内存", "bytes", "memory", "MemAvailable", noLabels, true),
	gauge("swap_percent", "micromgr_swap_used_percent", "Swap 使用率", "%", "memory", "Swap 使用比例", noLabels, true),
	gauge("memory_total", "node_memory_MemTotal_bytes", "物理内存总量", "bytes", "memory", "/proc/meminfo MemTotal", noLabels, true),
	gauge("memory_free", "node_memory_MemFree_bytes", "空闲内存", "bytes", "memory", "/proc/meminfo MemFree（不含缓存）", noLabels, true),
	gauge("memory_buffers", "node_memory_Buffers_bytes", "缓冲区内存", "bytes", "memory", "/proc/meminfo Buffers", noLabels, true),
	gauge("memory_cached", "node_memory_Cached_bytes", "页缓存", "bytes", "memory", "/proc/meminfo Cached", noLabels, true),
	gauge("memory_active", "node_memory_Active_bytes", "活跃内存", "bytes", "memory", "/proc/meminfo Active", noLabels, true),
	gauge("memory_inactive", "node_memory_Inactive_bytes", "非活跃内存", "bytes", "memory", "/proc/meminfo Inactive", noLabels, true),
	gauge("memory_dirty", "node_memory_Dirty_bytes", "待写回脏页", "bytes", "memory", "/proc/meminfo Dirty", noLabels, true),
	gauge("memory_writeback", "node_memory_Writeback_bytes", "正在写回内存", "bytes", "memory", "/proc/meminfo Writeback", noLabels, true),
	gauge("memory_swap_total", "node_memory_SwapTotal_bytes", "Swap 总量", "bytes", "memory", "/proc/meminfo SwapTotal", noLabels, false),
	gauge("memory_swap_free", "node_memory_SwapFree_bytes", "Swap 空闲", "bytes", "memory", "/proc/meminfo SwapFree", noLabels, true),
	gauge("memory_slab", "node_memory_Slab_bytes", "内核 Slab", "bytes", "memory", "/proc/meminfo Slab", noLabels, true),
	gauge("memory_slab_reclaimable", "node_memory_SReclaimable_bytes", "可回收 Slab", "bytes", "memory", "/proc/meminfo SReclaimable", noLabels, true),
	gauge("memory_shared", "node_memory_Shmem_bytes", "共享内存", "bytes", "memory", "/proc/meminfo Shmem", noLabels, true),

	// ----- Block devices -----
	counter("disk_reads_total", "node_disk_reads_completed_total", "磁盘读完成次数", "count", "disk", "/proc/diskstats 读完成计数（累计）", []string{"device"}),
	counter("disk_read_bytes_total", "node_disk_read_bytes_total", "磁盘读取字节", "bytes", "disk", "/proc/diskstats 读取扇区换算字节（累计）", []string{"device"}),
	counter("disk_read_time_total", "node_disk_read_time_seconds_total", "磁盘读耗时", "s", "disk", "块设备读操作累计耗时", []string{"device"}),
	counter("disk_writes_total", "node_disk_writes_completed_total", "磁盘写完成次数", "count", "disk", "/proc/diskstats 写完成计数（累计）", []string{"device"}),
	counter("disk_written_bytes_total", "node_disk_written_bytes_total", "磁盘写入字节", "bytes", "disk", "/proc/diskstats 写入扇区换算字节（累计）", []string{"device"}),
	counter("disk_write_time_total", "node_disk_write_time_seconds_total", "磁盘写耗时", "s", "disk", "块设备写操作累计耗时", []string{"device"}),
	gauge("disk_io_now", "node_disk_io_now", "进行中 I/O", "count", "disk", "当前正在处理的块设备 I/O 数", []string{"device"}, false),
	counter("disk_io_time_total", "node_disk_io_time_seconds_total", "磁盘 I/O 忙碌时间", "s", "disk", "块设备处于忙碌状态的累计时间", []string{"device"}),

	// ----- Filesystems -----
	gauge("disk_percent", "micromgr_filesystem_used_percent", "磁盘使用率", "%", "filesystem", "挂载点容量使用率", []string{"device", "mountpoint"}, true),
	gauge("inode_percent", "micromgr_filesystem_inode_used_percent", "Inode 使用率", "%", "filesystem", "挂载点 inode 使用率", []string{"device", "mountpoint"}, true),
	gauge("filesystem_size", "node_filesystem_size_bytes", "文件系统容量", "bytes", "filesystem", "挂载点总容量", []string{"device", "mountpoint", "fstype"}, false),
	gauge("filesystem_avail", "node_filesystem_avail_bytes", "文件系统可用容量", "bytes", "filesystem", "非特权用户可用容量", []string{"device", "mountpoint", "fstype"}, false),
	gauge("filesystem_free", "node_filesystem_free_bytes", "文件系统剩余容量", "bytes", "filesystem", "包含保留块的剩余容量", []string{"device", "mountpoint", "fstype"}, false),
	gauge("filesystem_files", "node_filesystem_files", "文件系统 inode 总量", "count", "filesystem", "挂载点 inode 总数", []string{"device", "mountpoint", "fstype"}, false),
	gauge("filesystem_files_free", "node_filesystem_files_free", "文件系统空闲 inode", "count", "filesystem", "挂载点空闲 inode 数", []string{"device", "mountpoint", "fstype"}, true),
	gauge("filesystem_readonly", "node_filesystem_readonly", "文件系统只读状态", "boolean", "filesystem", "挂载点是否只读（1=只读）", []string{"device", "mountpoint", "fstype"}, true),

	// ----- Network: legacy per-second rates (kept for compatibility) -----
	gauge("net_rx_bps", "micromgr_network_receive_bytes_per_second", "网络入口", "B/s", "network", "各网卡接收字节速率", []string{"nic"}, true),
	gauge("net_tx_bps", "micromgr_network_transmit_bytes_per_second", "网络出口", "B/s", "network", "各网卡发送字节速率", []string{"nic"}, true),
	gauge("net_rx_pps", "micromgr_network_receive_packets_per_second", "入口包速率", "pps", "network", "各网卡接收包速率", []string{"nic"}, true),
	gauge("net_tx_pps", "micromgr_network_transmit_packets_per_second", "出口包速率", "pps", "network", "各网卡发送包速率", []string{"nic"}, true),
	gauge("net_rx_errors", "micromgr_network_receive_errors_per_second", "入口错误", "/s", "network", "网卡接收错误速率", []string{"nic"}, true),
	gauge("net_tx_errors", "micromgr_network_transmit_errors_per_second", "出口错误", "/s", "network", "网卡发送错误速率", []string{"nic"}, true),
	gauge("net_rx_drops", "micromgr_network_receive_drops_per_second", "入口丢包", "/s", "network", "网卡接收丢包速率", []string{"nic"}, true),
	gauge("net_tx_drops", "micromgr_network_transmit_drops_per_second", "出口丢包", "/s", "network", "网卡发送丢包速率", []string{"nic"}, true),

	// ----- Network: Prometheus-style counters and link state -----
	counter("net_receive_bytes_total", "node_network_receive_bytes_total", "网卡累计接收字节", "bytes", "network", "/proc/net/dev 累计接收字节", []string{"nic"}),
	counter("net_transmit_bytes_total", "node_network_transmit_bytes_total", "网卡累计发送字节", "bytes", "network", "/proc/net/dev 累计发送字节", []string{"nic"}),
	counter("net_receive_packets_total", "node_network_receive_packets_total", "网卡累计接收包", "count", "network", "/proc/net/dev 累计接收包", []string{"nic"}),
	counter("net_transmit_packets_total", "node_network_transmit_packets_total", "网卡累计发送包", "count", "network", "/proc/net/dev 累计发送包", []string{"nic"}),
	counter("net_receive_errs_total", "node_network_receive_errs_total", "网卡累计接收错误", "count", "network", "/proc/net/dev 累计接收错误", []string{"nic"}),
	counter("net_transmit_errs_total", "node_network_transmit_errs_total", "网卡累计发送错误", "count", "network", "/proc/net/dev 累计发送错误", []string{"nic"}),
	counter("net_receive_drops_total", "node_network_receive_drop_total", "网卡累计接收丢包", "count", "network", "/proc/net/dev 累计接收丢包", []string{"nic"}),
	counter("net_transmit_drops_total", "node_network_transmit_drop_total", "网卡累计发送丢包", "count", "network", "/proc/net/dev 累计发送丢包", []string{"nic"}),
	gauge("net_up", "node_network_up", "网卡链路状态", "boolean", "network", "网卡 carrier 状态（1=up，0=down）", []string{"nic"}, false),
	gauge("net_mtu_bytes", "node_network_mtu_bytes", "网卡 MTU", "bytes", "network", "网卡最大传输单元", []string{"nic"}, false),

	// ----- TCP / sockets / conntrack -----
	gauge("tcp_connections", "micromgr_tcp_connections", "TCP 连接", "count", "network", "按状态统计的 TCP 连接数（IPv4+IPv6）", []string{"state"}, false),
	gauge("sockstat_sockets_used", "node_sockstat_sockets_used", "已用 socket", "count", "network", "/proc/net/sockstat 已分配 socket", noLabels, true),
	gauge("sockstat_tcp_inuse", "node_sockstat_TCP_inuse", "TCP 已用", "count", "network", "处于已分配状态的 TCP socket", noLabels, true),
	gauge("sockstat_tcp_orphan", "node_sockstat_TCP_orphan", "TCP 孤儿连接", "count", "network", "无文件句柄引用的 TCP socket", noLabels, true),
	gauge("sockstat_tcp_tw", "node_sockstat_TCP_tw", "TCP TIME_WAIT", "count", "network", "TIME_WAIT 状态 TCP socket", noLabels, true),
	gauge("sockstat_tcp_alloc", "node_sockstat_TCP_alloc", "TCP 已分配", "count", "network", "已分配 TCP socket 总数", noLabels, true),
	gauge("sockstat_udp_inuse", "node_sockstat_UDP_inuse", "UDP 已用", "count", "network", "已分配 UDP socket", noLabels, true),
	gauge("conntrack_entries", "node_nf_conntrack_entries", "连接跟踪条目", "count", "network", "nf_conntrack 当前条目数（需可读）", noLabels, true),
	gauge("conntrack_entries_limit", "node_nf_conntrack_entries_limit", "连接跟踪上限", "count", "network", "nf_conntrack 最大条目数（需可读）", noLabels, false),

	// ----- System / kernel -----
	gauge("boot_time_seconds", "node_boot_time_seconds", "系统启动时间", "s", "system", "/proc/stat btime 对应的 Unix 时间戳", noLabels, false),
	gauge("entropy_available_bits", "node_entropy_available_bits", "可用熵", "bits", "system", "/proc/sys/kernel/random/entropy_avail", noLabels, true),
	gauge("entropy_pool_size_bits", "node_entropy_pool_size_bits", "熵池大小", "bits", "system", "/proc/sys/kernel/random/poolsize", noLabels, false),
	gauge("filefd_allocated", "node_filefd_allocated", "已分配文件句柄", "count", "system", "/proc/sys/fs/file-nr 已分配文件句柄", noLabels, false),
	gauge("filefd_maximum", "node_filefd_maximum", "文件句柄上限", "count", "system", "/proc/sys/fs/file-nr 系统上限", noLabels, false),
	gauge("filefd_used_percent", "micromgr_filefd_used_percent", "文件句柄使用率", "%", "system", "已分配文件句柄占系统上限比例", noLabels, true),
	gauge("procs_running", "micromgr_procs_running", "运行中进程", "count", "system", "处于运行态的进程数", noLabels, true),
	gauge("procs_blocked", "node_procs_blocked", "阻塞进程", "count", "system", "等待 I/O 的阻塞进程数", noLabels, true),
	counter("context_switches_total", "node_context_switches_total", "上下文切换", "count", "system", "/proc/stat ctxt 累计上下文切换", noLabels),
	counter("forks_total", "node_forks_total", "进程创建", "count", "system", "/proc/stat processes 累计 fork 数", noLabels),
	counter("interrupts_total", "node_intr_total", "中断计数", "count", "system", "/proc/stat intr 累计中断数", noLabels),
	gauge("uptime_seconds", "micromgr_uptime_seconds", "运行时长", "s", "system", "系统运行时长", noLabels, false),

	// ----- Agent itself -----
	gauge("agent_info", "micromgr_agent_info", "Agent 信息", "info", "agent", "Agent 版本标签（值为 1）", []string{"version"}, false),
	gauge("agent_collect_duration_seconds", "micromgr_agent_collect_duration_seconds", "上次采集耗时", "s", "agent", "Agent 上一次指标采集耗时", noLabels, true),
	counter("agent_collect_errors_total", "micromgr_agent_collect_errors_total", "采集错误计数", "count", "agent", "Agent 采集过程中累计读取错误次数", noLabels),
	gauge("agent_collect_success", "micromgr_agent_collect_success", "上次采集状态", "boolean", "agent", "上一次采集是否无错误完成（1=成功）", noLabels, true),
}

var catalogByName = func() map[string]MetricDef {
	m := make(map[string]MetricDef, len(Catalog))
	for _, d := range Catalog {
		m[d.Name] = d
	}
	return m
}()

// ByName resolves a metric name from the catalog. Only catalog metrics are
// accepted from agents and only catalog keys may be used by API callers.
func ByName(name string) (MetricDef, bool) {
	d, ok := catalogByName[name]
	return d, ok
}

// ByKey resolves a catalog key.
func ByKey(key string) (MetricDef, bool) {
	for _, d := range Catalog {
		if d.Key == key {
			return d, true
		}
	}
	return MetricDef{}, false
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

// allowedLabels is the closed label allowlist accepted from agents. Control
// labels (host_id, host_name, instance) are injected by the control plane and
// stripped from agent input.
var allowedLabels = map[string]bool{
	"device": true, "mountpoint": true, "fstype": true, "nic": true,
	"mode": true, "cpu": true, "state": true, "version": true,
}

// ValidateAgentSamples enforces the catalog metric allowlist and closed label
// allowlist for samples returned by an agent. It drops samples with unknown
// metric names, unknown labels, duplicates, or overlong label values.
func ValidateAgentSamples(samples []Sample) []Sample {
	out := make([]Sample, 0, len(samples))
	seen := make(map[string]struct{}, len(samples))
	for _, s := range samples {
		if _, ok := catalogByName[s.Name]; !ok {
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
			}
			if !allowedLabels[k] || len(v) > 128 {
				bad = true
				break
			}
			clean[k] = v
		}
		if bad {
			continue
		}
		s.Labels = clean
		// Reject duplicate series within one scrape (same name + label set):
		// Prometheus remote write would otherwise reject the whole batch.
		key := s.Name
		if len(clean) > 0 {
			names := make([]string, 0, len(clean))
			for k := range clean {
				names = append(names, k)
			}
			sortStrings(names)
			for _, k := range names {
				key += "\x00" + k + "=" + clean[k]
			}
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}
