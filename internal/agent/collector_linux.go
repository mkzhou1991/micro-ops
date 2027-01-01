//go:build linux

package agent

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// linuxState holds the previous scrape snapshot for rate calculations and
// agent self-observability. collectMu (collector_mutex.go) serializes access.
type linuxState struct {
	prevCPU      map[string]cpuLine
	hasCPU       bool
	prevNet      map[string]netCounters
	prevNetTime  time.Time
	hasNet       bool
	lastDuration float64
	lastSuccess  bool
	errorsTotal  uint64
}

var collectorRuntime = linuxState{lastSuccess: true}

// collectLocked produces one coherent Prometheus-text sample set. Collection is
// best-effort per subsystem: an unreadable optional file skips its metrics and
// increments the agent error counter, without failing the whole scrape.
func (c *Collector) collectLocked() (string, error) {
	started := time.Now()
	var sb strings.Builder
	state := &collectorRuntime
	curErrors := 0

	fmt.Fprintf(&sb, "# HELP micromgr_agent_info Agent build info\n# TYPE micromgr_agent_info gauge\nmicromgr_agent_info{version=%q} 1\n", c.Version)
	fmt.Fprintf(&sb, "micromgr_agent_collect_duration_seconds %.6f\n", state.lastDuration)
	fmt.Fprintf(&sb, "micromgr_agent_collect_errors_total %d\n", state.errorsTotal)
	success := 0.0
	if state.lastSuccess {
		success = 1
	}
	fmt.Fprintf(&sb, "micromgr_agent_collect_success %.0f\n", success)

	// ---------------- CPU / load / kernel counters ----------------
	if raw, err := os.ReadFile("/proc/stat"); err != nil {
		curErrors++
	} else {
		lines := parseCPULines(string(raw))
		if len(lines) == 0 {
			curErrors++
		} else {
			if !state.hasCPU {
				state.prevCPU = lines
				state.hasCPU = true
				time.Sleep(120 * time.Millisecond)
				if raw2, err2 := os.ReadFile("/proc/stat"); err2 == nil {
					if l2 := parseCPULines(string(raw2)); len(l2) > 0 {
						lines = l2
					}
				}
			}
			comp := computeCPUPercents(state.prevCPU, lines)
			state.prevCPU = lines
			fmt.Fprintf(&sb, "micromgr_cpu_usage_percent %.4f\n", comp.UsagePercent)
			for _, mode := range cpuModeOrder {
				fmt.Fprintf(&sb, "micromgr_cpu_mode_percent{mode=%q} %.4f\n", mode, comp.Modes[mode])
			}
			for _, core := range comp.Cores {
				fmt.Fprintf(&sb, "micromgr_cpu_core_usage_percent{cpu=%q} %.4f\n", core.CPU, core.Usage)
			}
		}
		if totals := parseProcStatTotals(string(raw)); len(totals) > 0 {
			if v, ok := totals["btime"]; ok {
				fmt.Fprintf(&sb, "node_boot_time_seconds %.0f\n", v)
			}
			if v, ok := totals["processes"]; ok {
				fmt.Fprintf(&sb, "node_forks_total %.0f\n", v)
			}
			if v, ok := totals["procs_running"]; ok {
				fmt.Fprintf(&sb, "micromgr_procs_running %.0f\n", v)
			}
			if v, ok := totals["procs_blocked"]; ok {
				fmt.Fprintf(&sb, "node_procs_blocked %.0f\n", v)
			}
			if v, ok := totals["ctxt"]; ok {
				fmt.Fprintf(&sb, "node_context_switches_total %.0f\n", v)
			}
			if v, ok := totals["intr"]; ok {
				fmt.Fprintf(&sb, "node_intr_total %.0f\n", v)
			}
		}
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) >= 3 {
			fmt.Fprintf(&sb, "micromgr_load1 %s\nmicromgr_load5 %s\nmicromgr_load15 %s\n", f[0], f[1], f[2])
		}
	} else {
		curErrors++
	}

	// ---------------- Memory / swap ----------------
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		vals := parseMeminfo(string(raw))
		total := vals["MemTotal"]
		avail := vals["MemAvailable"]
		if avail == 0 && total > 0 {
			avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
		}
		if total > 0 {
			fmt.Fprintf(&sb, "micromgr_memory_used_percent %.4f\n", clampPct((total-avail)/total*100))
			fmt.Fprintf(&sb, "micromgr_memory_available_bytes %.0f\n", avail)
		}
		swapTotal, swapFree := vals["SwapTotal"], vals["SwapFree"]
		if swapTotal > 0 {
			fmt.Fprintf(&sb, "micromgr_swap_used_percent %.4f\n", clampPct((swapTotal-swapFree)/swapTotal*100))
		} else {
			fmt.Fprintf(&sb, "micromgr_swap_used_percent 0\n")
		}
		for _, m := range []struct {
			memKey string
			metric string
		}{
			{"MemTotal", "node_memory_MemTotal_bytes"}, {"MemFree", "node_memory_MemFree_bytes"},
			{"Buffers", "node_memory_Buffers_bytes"}, {"Cached", "node_memory_Cached_bytes"},
			{"Active", "node_memory_Active_bytes"}, {"Inactive", "node_memory_Inactive_bytes"},
			{"Dirty", "node_memory_Dirty_bytes"}, {"Writeback", "node_memory_Writeback_bytes"},
			{"SwapTotal", "node_memory_SwapTotal_bytes"}, {"SwapFree", "node_memory_SwapFree_bytes"},
			{"Slab", "node_memory_Slab_bytes"}, {"SReclaimable", "node_memory_SReclaimable_bytes"},
			{"Shmem", "node_memory_Shmem_bytes"},
		} {
			if v, ok := vals[m.memKey]; ok {
				fmt.Fprintf(&sb, "%s %.0f\n", m.metric, v)
			}
		}
	} else {
		curErrors++
	}

	// ---------------- Filesystems ----------------
	if raw, err := os.ReadFile("/proc/mounts"); err == nil {
		for _, d := range statFilesystems(filterMountEntries(parseMountEntries(string(raw)))) {
			dev := sanitizeLabelString(d.Device, 64)
			mp := sanitizeLabelString(d.Mountpoint, 128)
			fmt.Fprintf(&sb, "micromgr_filesystem_used_percent{device=%q,mountpoint=%q} %.4f\n", dev, mp, d.UsedPercent)
			fmt.Fprintf(&sb, "micromgr_filesystem_inode_used_percent{device=%q,mountpoint=%q} %.4f\n", dev, mp, d.InodeUsedPercent)
			fsType := sanitizeLabelString(d.FSType, 32)
			fmt.Fprintf(&sb, "node_filesystem_size_bytes{device=%q,mountpoint=%q,fstype=%q} %.0f\n", dev, mp, fsType, d.SizeBytes)
			fmt.Fprintf(&sb, "node_filesystem_avail_bytes{device=%q,mountpoint=%q,fstype=%q} %.0f\n", dev, mp, fsType, d.AvailBytes)
			fmt.Fprintf(&sb, "node_filesystem_free_bytes{device=%q,mountpoint=%q,fstype=%q} %.0f\n", dev, mp, fsType, d.FreeBytes)
			fmt.Fprintf(&sb, "node_filesystem_files{device=%q,mountpoint=%q,fstype=%q} %.0f\n", dev, mp, fsType, d.Files)
			fmt.Fprintf(&sb, "node_filesystem_files_free{device=%q,mountpoint=%q,fstype=%q} %.0f\n", dev, mp, fsType, d.FilesFree)
			ro := 0
			if d.ReadOnly {
				ro = 1
			}
			fmt.Fprintf(&sb, "node_filesystem_readonly{device=%q,mountpoint=%q,fstype=%q} %d\n", dev, mp, fsType, ro)
		}
	} else {
		curErrors++
	}

	// ---------------- Block device I/O ----------------
	if raw, err := os.ReadFile("/proc/diskstats"); err == nil {
		for _, d := range parseDiskStats(string(raw), readWholeBlockDevices()) {
			dev := sanitizeLabelString(d.Device, 64)
			fmt.Fprintf(&sb, "node_disk_reads_completed_total{device=%q} %.0f\n", dev, d.Reads)
			fmt.Fprintf(&sb, "node_disk_read_bytes_total{device=%q} %.0f\n", dev, d.ReadBytes)
			fmt.Fprintf(&sb, "node_disk_read_time_seconds_total{device=%q} %.6f\n", dev, d.ReadSeconds)
			fmt.Fprintf(&sb, "node_disk_writes_completed_total{device=%q} %.0f\n", dev, d.Writes)
			fmt.Fprintf(&sb, "node_disk_written_bytes_total{device=%q} %.0f\n", dev, d.WrittenBytes)
			fmt.Fprintf(&sb, "node_disk_write_time_seconds_total{device=%q} %.6f\n", dev, d.WriteSeconds)
			fmt.Fprintf(&sb, "node_disk_io_now{device=%q} %.0f\n", dev, d.InProgress)
			fmt.Fprintf(&sb, "node_disk_io_time_seconds_total{device=%q} %.6f\n", dev, d.IOTimeSeconds)
		}
	} else {
		curErrors++
	}

	// ---------------- Network interfaces ----------------
	curNet := map[string]netCounters{}
	if raw, err := os.ReadFile("/proc/net/dev"); err == nil {
		curNet = parseNetDev(string(raw))
		now := time.Now()
		for _, nic := range sortedNetNames(curNet) {
			cnt := curNet[nic]
			label := sanitizeLabelString(nic, 32)
			rx, tx, rxPps, txPps, rxErr, txErr, rxDrop, txDrop := 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
			if state.hasNet {
				if p, ok := state.prevNet[nic]; ok {
					if dt := now.Sub(state.prevNetTime).Seconds(); dt > 0.2 {
						rx = max0((cnt.rxBytes - p.rxBytes) / dt)
						tx = max0((cnt.txBytes - p.txBytes) / dt)
						rxPps = max0((cnt.rxPackets - p.rxPackets) / dt)
						txPps = max0((cnt.txPackets - p.txPackets) / dt)
						rxErr = max0((cnt.rxErrors - p.rxErrors) / dt)
						txErr = max0((cnt.txErrors - p.txErrors) / dt)
						rxDrop = max0((cnt.rxDrops - p.rxDrops) / dt)
						txDrop = max0((cnt.txDrops - p.txDrops) / dt)
					}
				}
			}
			if nic != "lo" {
				fmt.Fprintf(&sb, "micromgr_network_receive_bytes_per_second{nic=%q} %.4f\n", label, rx)
				fmt.Fprintf(&sb, "micromgr_network_transmit_bytes_per_second{nic=%q} %.4f\n", label, tx)
				fmt.Fprintf(&sb, "micromgr_network_receive_packets_per_second{nic=%q} %.4f\n", label, rxPps)
				fmt.Fprintf(&sb, "micromgr_network_transmit_packets_per_second{nic=%q} %.4f\n", label, txPps)
				fmt.Fprintf(&sb, "micromgr_network_receive_errors_per_second{nic=%q} %.4f\n", label, rxErr)
				fmt.Fprintf(&sb, "micromgr_network_transmit_errors_per_second{nic=%q} %.4f\n", label, txErr)
				fmt.Fprintf(&sb, "micromgr_network_receive_drops_per_second{nic=%q} %.4f\n", label, rxDrop)
				fmt.Fprintf(&sb, "micromgr_network_transmit_drops_per_second{nic=%q} %.4f\n", label, txDrop)
			}
			fmt.Fprintf(&sb, "node_network_receive_bytes_total{nic=%q} %.0f\n", label, cnt.rxBytes)
			fmt.Fprintf(&sb, "node_network_transmit_bytes_total{nic=%q} %.0f\n", label, cnt.txBytes)
			fmt.Fprintf(&sb, "node_network_receive_packets_total{nic=%q} %.0f\n", label, cnt.rxPackets)
			fmt.Fprintf(&sb, "node_network_transmit_packets_total{nic=%q} %.0f\n", label, cnt.txPackets)
			fmt.Fprintf(&sb, "node_network_receive_errs_total{nic=%q} %.0f\n", label, cnt.rxErrors)
			fmt.Fprintf(&sb, "node_network_transmit_errs_total{nic=%q} %.0f\n", label, cnt.txErrors)
			fmt.Fprintf(&sb, "node_network_receive_drop_total{nic=%q} %.0f\n", label, cnt.rxDrops)
			fmt.Fprintf(&sb, "node_network_transmit_drop_total{nic=%q} %.0f\n", label, cnt.txDrops)
			fmt.Fprintf(&sb, "node_network_up{nic=%q} %d\n", label, readNetUp(nic))
			if mtu, ok := readNetMTU(nic); ok {
				fmt.Fprintf(&sb, "node_network_mtu_bytes{nic=%q} %.0f\n", label, mtu)
			}
		}
		state.prevNet = curNet
		state.prevNetTime = now
		state.hasNet = true
	} else {
		curErrors++
	}

	// ---------------- TCP states / sockstat ----------------
	var tcpRaw []string
	if raw, err := os.ReadFile("/proc/net/tcp"); err == nil {
		tcpRaw = append(tcpRaw, string(raw))
	} else {
		curErrors++
	}
	if raw, err := os.ReadFile("/proc/net/tcp6"); err == nil {
		tcpRaw = append(tcpRaw, string(raw))
	}
	states := parseTCPStates(tcpRaw...)
	emittedState := false
	for _, st := range tcpStateOrder {
		if n := states[st]; n > 0 {
			fmt.Fprintf(&sb, "micromgr_tcp_connections{state=%q} %d\n", st, n)
			emittedState = true
		}
	}
	if !emittedState {
		fmt.Fprintf(&sb, "micromgr_tcp_connections{state=\"LISTEN\"} 0\n")
	}
	if raw, err := os.ReadFile("/proc/net/sockstat"); err == nil {
		vals := parseSockstat(string(raw))
		for _, m := range []struct{ key, metric string }{
			{"sockets_used", "node_sockstat_sockets_used"},
			{"TCP_inuse", "node_sockstat_TCP_inuse"},
			{"TCP_orphan", "node_sockstat_TCP_orphan"},
			{"TCP_tw", "node_sockstat_TCP_tw"},
			{"TCP_alloc", "node_sockstat_TCP_alloc"},
			{"UDP_inuse", "node_sockstat_UDP_inuse"},
		} {
			if v, ok := vals[m.key]; ok {
				fmt.Fprintf(&sb, "%s %.0f\n", m.metric, v)
			}
		}
	} else {
		curErrors++
	}

	// ---------------- Conntrack (optional) ----------------
	countPath := "/proc/sys/net/netfilter/nf_conntrack_count"
	maxPath := "/proc/sys/net/netfilter/nf_conntrack_max"
	if raw, err := os.ReadFile(countPath); err == nil {
		if v, ok := parseFirstFloat(string(raw)); ok {
			fmt.Fprintf(&sb, "node_nf_conntrack_entries %.0f\n", v)
		}
	}
	if raw, err := os.ReadFile(maxPath); err == nil {
		if v, ok := parseFirstFloat(string(raw)); ok {
			fmt.Fprintf(&sb, "node_nf_conntrack_entries_limit %.0f\n", v)
		}
	}

	// ---------------- File handles / entropy / uptime ----------------
	if raw, err := os.ReadFile("/proc/sys/fs/file-nr"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) >= 3 {
			used, _ := strconv.ParseFloat(f[0], 64)
			max, _ := strconv.ParseFloat(f[2], 64)
			fmt.Fprintf(&sb, "node_filefd_allocated %.0f\n", used)
			fmt.Fprintf(&sb, "node_filefd_maximum %.0f\n", max)
			if max > 0 {
				fmt.Fprintf(&sb, "micromgr_filefd_used_percent %.4f\n", clampPct(used/max*100))
			}
		}
	} else {
		curErrors++
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/random/entropy_avail"); err == nil {
		if v, ok := parseFirstFloat(string(raw)); ok {
			fmt.Fprintf(&sb, "node_entropy_available_bits %.0f\n", v)
		}
	}
	if raw, err := os.ReadFile("/proc/sys/kernel/random/poolsize"); err == nil {
		if v, ok := parseFirstFloat(string(raw)); ok {
			fmt.Fprintf(&sb, "node_entropy_pool_size_bits %.0f\n", v)
		}
	}
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		if v, ok := parseFirstFloat(string(raw)); ok {
			fmt.Fprintf(&sb, "micromgr_uptime_seconds %.0f\n", v)
		}
	} else {
		curErrors++
	}

	state.lastDuration = time.Since(started).Seconds()
	state.lastSuccess = curErrors == 0
	state.errorsTotal += uint64(curErrors)
	return sb.String(), nil
}

func statFilesystems(entries []mountEntry) []diskSample {
	out := make([]diskSample, 0, len(entries))
	for _, e := range entries {
		fs := syscall.Statfs_t{}
		if err := syscall.Statfs(e.Mountpoint, &fs); err != nil || fs.Blocks == 0 {
			continue
		}
		dev := e.Device
		if dev == "" || !safeLabelRE.MatchString(dev) {
			dev = e.Mountpoint
		}
		usedPct := float64(fs.Blocks-fs.Bavail) / float64(fs.Blocks) * 100
		inodePct := 0.0
		if fs.Files > 0 {
			inodePct = float64(fs.Files-fs.Ffree) / float64(fs.Files) * 100
		}
		bsize := float64(fs.Bsize)
		out = append(out, diskSample{
			Device: dev, Mountpoint: e.Mountpoint, FSType: e.FSType,
			UsedPercent: clampPct(usedPct), InodeUsedPercent: clampPct(inodePct),
			SizeBytes: float64(fs.Blocks) * bsize, AvailBytes: float64(fs.Bavail) * bsize,
			FreeBytes: float64(fs.Bfree) * bsize, Files: float64(fs.Files), FilesFree: float64(fs.Ffree),
			// Linux ST_RDONLY is 0x1; syscall does not export the constant.
			ReadOnly: e.ReadOnly || fs.Flags&1 != 0,
		})
	}
	return out
}

func readWholeBlockDevices() map[string]bool {
	entries, err := os.ReadDir("/sys/block")
	if err != nil {
		return nil
	}
	out := make(map[string]bool, len(entries))
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") ||
			strings.HasPrefix(name, "zram") || strings.HasPrefix(name, "fd") || strings.HasPrefix(name, "sr") {
			continue
		}
		if safeLabelRE.MatchString(name) {
			out[name] = true
		}
	}
	return out
}

func readNetUp(nic string) int {
	base := filepath.Join("/sys/class/net", nic)
	if raw, err := os.ReadFile(filepath.Join(base, "carrier")); err == nil {
		if strings.TrimSpace(string(raw)) == "1" {
			return 1
		}
		return 0
	}
	if raw, err := os.ReadFile(filepath.Join(base, "operstate")); err == nil {
		if strings.TrimSpace(string(raw)) == "up" {
			return 1
		}
	}
	return 0
}

func readNetMTU(nic string) (float64, bool) {
	raw, err := os.ReadFile(filepath.Join("/sys/class/net", nic, "mtu"))
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func collectHostInfo(version string) HostInfo {
	hostname, _ := os.Hostname()
	osName := runtime.GOOS
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		vals := parseKeyValueLines(string(raw))
		if vals["PRETTY_NAME"] != "" {
			osName = vals["PRETTY_NAME"]
		}
	}
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	bootID, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	cpuModel := ""
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.ToLower(line), "model name") {
				if idx := strings.Index(line, ":"); idx >= 0 {
					cpuModel = strings.TrimSpace(line[idx+1:])
				}
				break
			}
		}
	}
	var ips []string
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP.IsLoopback() {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				ips = append(ips, v4.String())
			} else if ipNet.IP.IsGlobalUnicast() {
				ips = append(ips, ipNet.IP.String())
			}
		}
	}
	return HostInfo{
		Hostname: hostname, OS: strings.TrimSpace(osName), Kernel: strings.TrimSpace(string(kernel)),
		Arch: runtime.GOARCH, CPUModel: cpuModel, CPUCores: int32(runtime.NumCPU()),
		MemBytes: readMemTotal(), IPAddresses: ips, AgentVersion: version,
		BootID:           strings.TrimSpace(string(bootID)),
		CapabilitiesJSON: `{"systemd":false,"journald":false,"docker":false,"nftables":false,"procfs":true}`,
	}
}

func parseKeyValueLines(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "="); idx > 0 {
			out[line[:idx]] = strings.Trim(strings.TrimSpace(line[idx+1:]), `"`)
		}
	}
	return out
}

func readMemTotal() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "MemTotal:") {
			f := strings.Fields(sc.Text())
			if len(f) >= 2 {
				n, _ := strconv.ParseInt(f[1], 10, 64)
				return n * 1024
			}
		}
	}
	return 0
}
