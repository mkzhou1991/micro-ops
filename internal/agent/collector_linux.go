//go:build linux

package agent

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var safeLabelRE = regexp.MustCompile(`^[A-Za-z0-9_.:@/-]+$`)

func (c *Collector) collectLocked() (string, error) {
	now := time.Now()
	var sb strings.Builder
	sb.WriteString("# HELP micromgr_agent_info Agent build info\n# TYPE micromgr_agent_info gauge\n")
	fmt.Fprintf(&sb, "micromgr_agent_info{version=%q} 1\n", c.Version)

	if cpu, ok := c.cpuDelta(); ok {
		fmt.Fprintf(&sb, "micromgr_cpu_usage_percent %.4f\n", cpu.usage)
		fmt.Fprintf(&sb, "micromgr_cpu_mode_percent{mode=\"user\"} %.4f\n", cpu.user)
		fmt.Fprintf(&sb, "micromgr_cpu_mode_percent{mode=\"system\"} %.4f\n", cpu.system)
		fmt.Fprintf(&sb, "micromgr_cpu_mode_percent{mode=\"iowait\"} %.4f\n", cpu.iowait)
		fmt.Fprintf(&sb, "micromgr_cpu_mode_percent{mode=\"steal\"} %.4f\n", cpu.steal)
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) >= 3 {
			fmt.Fprintf(&sb, "micromgr_load1 %s\nmicromgr_load5 %s\nmicromgr_load15 %s\n", f[0], f[1], f[2])
		}
	}
	writeMeminfo(&sb)
	for _, d := range collectFilesystems() {
		fmt.Fprintf(&sb, "micromgr_filesystem_used_percent{device=%q,mountpoint=%q} %.4f\n",
			sanitizeLabelString(d.Name, 64), sanitizeLabelString(d.Mountpoint, 128), d.UsedPercent)
		fmt.Fprintf(&sb, "micromgr_filesystem_inode_used_percent{device=%q,mountpoint=%q} %.4f\n",
			sanitizeLabelString(d.Name, 64), sanitizeLabelString(d.Mountpoint, 128), d.InodeUsedPercent)
	}
	c.writeNetwork(&sb, now)
	writeTCPStates(&sb)
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) > 0 {
			fmt.Fprintf(&sb, "micromgr_uptime_seconds %s\n", f[0])
		}
	}
	if raw, err := os.ReadFile("/proc/sys/fs/file-nr"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) >= 3 {
			used, _ := strconv.ParseFloat(f[0], 64)
			max, _ := strconv.ParseFloat(f[2], 64)
			if max > 0 {
				fmt.Fprintf(&sb, "micromgr_filefd_used_percent %.4f\n", used/max*100)
			}
		}
	}
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "procs_running ") {
				f := strings.Fields(line)
				if len(f) == 2 {
					fmt.Fprintf(&sb, "micromgr_procs_running %s\n", f[1])
				}
				break
			}
		}
	}
	return sb.String(), nil
}

type cpuDeltaResult struct {
	usage, user, system, iowait, steal float64
}

var (
	cpuMu       sync.Mutex
	prevCPU     cpuTimes
	prevNet     map[string]netCounters
	prevNetTime time.Time
	cpuHasPrev  bool
	netHasPrev  bool
)

func readCPU() (cpuTimes, bool) {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 8 {
			return cpuTimes{}, false
		}
		v := make([]float64, 0, 10)
		for _, x := range f[1:] {
			n, _ := strconv.ParseFloat(x, 64)
			v = append(v, n)
		}
		// user nice system idle iowait irq softirq steal [guest guest_nice]
		user, nice, system, idle, iowait, irq, softirq, steal := v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]
		total := user + nice + system + idle + iowait + irq + softirq + steal
		return cpuTimes{
			total: total, idle: idle + iowait,
			user: user + nice, system: system + irq + softirq, iowait: iowait, steal: steal,
		}, true
	}
	return cpuTimes{}, false
}

func (c *Collector) cpuDelta() (cpuDeltaResult, bool) {
	cpuMu.Lock()
	defer cpuMu.Unlock()
	cur, ok := readCPU()
	if !ok {
		return cpuDeltaResult{}, false
	}
	if !cpuHasPrev {
		prevCPU = cur
		cpuHasPrev = true
		time.Sleep(120 * time.Millisecond)
		cur, ok = readCPU()
		if !ok {
			return cpuDeltaResult{}, false
		}
	}
	res := cpuDeltaResult{}
	dt := cur.total - prevCPU.total
	if dt > 0 {
		res.usage = clampPct((1 - (cur.idle-prevCPU.idle)/dt) * 100)
		res.user = clampPct((cur.user - prevCPU.user) / dt * 100)
		res.system = clampPct((cur.system - prevCPU.system) / dt * 100)
		res.iowait = clampPct((cur.iowait - prevCPU.iowait) / dt * 100)
		res.steal = clampPct((cur.steal - prevCPU.steal) / dt * 100)
	}
	prevCPU = cur
	return res, true
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func writeMeminfo(sb *strings.Builder) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}
	vals := map[string]float64{}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		f := strings.Fields(parts[1])
		if len(f) == 0 {
			continue
		}
		n, _ := strconv.ParseFloat(f[0], 64)
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		vals[parts[0]] = n
	}
	total := vals["MemTotal"]
	avail := vals["MemAvailable"]
	if avail == 0 && total > 0 {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	if total > 0 {
		used := total - avail
		fmt.Fprintf(sb, "micromgr_memory_used_percent %.4f\n", clampPct(used/total*100))
		fmt.Fprintf(sb, "micromgr_memory_available_bytes %.0f\n", avail)
	}
	swapTotal, swapFree := vals["SwapTotal"], vals["SwapFree"]
	if swapTotal > 0 {
		fmt.Fprintf(sb, "micromgr_swap_used_percent %.4f\n", clampPct((swapTotal-swapFree)/swapTotal*100))
	} else {
		fmt.Fprintf(sb, "micromgr_swap_used_percent 0\n")
	}
}

func collectFilesystems() []diskSample {
	mounts := map[string]string{}
	if raw, err := os.ReadFile("/proc/mounts"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				mounts[f[1]] = f[0]
			}
		}
	}
	candidates := []string{"/"}
	for _, p := range []string{"/data", "/var/lib", "/home"} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			candidates = append(candidates, p)
		}
	}
	seen := map[string]bool{}
	var out []diskSample
	for _, mount := range candidates {
		fs := syscall.Statfs_t{}
		if err := syscall.Statfs(mount, &fs); err != nil || fs.Blocks == 0 {
			continue
		}
		key := fmt.Sprintf("%d:%d", fs.Blocks, fs.Bavail)
		if mount != "/" && seen[key] {
			continue
		}
		seen[key] = true
		dev := mounts[mount]
		if dev == "" || !safeLabelRE.MatchString(dev) {
			dev = mount
		}
		usedPct := float64(fs.Blocks-fs.Bavail) / float64(fs.Blocks) * 100
		inodePct := 0.0
		if fs.Files > 0 {
			inodePct = float64(fs.Files-fs.Ffree) / float64(fs.Files) * 100
		}
		out = append(out, diskSample{Name: dev, Mountpoint: mount, UsedPercent: usedPct, InodeUsedPercent: inodePct})
		if len(out) >= 4 {
			break
		}
	}
	return out
}

func readNetCounters() map[string]netCounters {
	out := map[string]netCounters{}
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return out
	}
	for i, line := range strings.Split(string(raw), "\n") {
		if i < 2 || !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		name := strings.TrimSpace(parts[0])
		if name == "lo" || !safeLabelRE.MatchString(name) {
			continue
		}
		f := strings.Fields(parts[1])
		if len(f) < 16 {
			continue
		}
		parse := func(idx int) float64 { n, _ := strconv.ParseFloat(f[idx], 64); return n }
		out[name] = netCounters{
			rxBytes: parse(0), rxPackets: parse(1), rxErrors: parse(2), rxDrops: parse(3),
			txBytes: parse(8), txPackets: parse(9), txErrors: parse(10), txDrops: parse(11),
		}
	}
	return out
}

func (c *Collector) writeNetwork(sb *strings.Builder, now time.Time) {
	cur := readNetCounters()
	for nic, cnt := range cur {
		var rxBps, txBps, rxPps, txPps, rxErr, txErr, rxDrop, txDrop float64
		if netHasPrev {
			dt := now.Sub(prevNetTime).Seconds()
			if dt > 0.2 {
				if p, ok := prevNet[nic]; ok {
					rxBps = max0((cnt.rxBytes - p.rxBytes) / dt)
					txBps = max0((cnt.txBytes - p.txBytes) / dt)
					rxPps = max0((cnt.rxPackets - p.rxPackets) / dt)
					txPps = max0((cnt.txPackets - p.txPackets) / dt)
					rxErr = max0((cnt.rxErrors - p.rxErrors) / dt)
					txErr = max0((cnt.txErrors - p.txErrors) / dt)
					rxDrop = max0((cnt.rxDrops - p.rxDrops) / dt)
					txDrop = max0((cnt.txDrops - p.txDrops) / dt)
				}
			}
		}
		label := sanitizeLabelString(nic, 32)
		fmt.Fprintf(sb, "micromgr_network_receive_bytes_per_second{nic=%q} %.4f\n", label, rxBps)
		fmt.Fprintf(sb, "micromgr_network_transmit_bytes_per_second{nic=%q} %.4f\n", label, txBps)
		fmt.Fprintf(sb, "micromgr_network_receive_packets_per_second{nic=%q} %.4f\n", label, rxPps)
		fmt.Fprintf(sb, "micromgr_network_transmit_packets_per_second{nic=%q} %.4f\n", label, txPps)
		fmt.Fprintf(sb, "micromgr_network_receive_errors_per_second{nic=%q} %.4f\n", label, rxErr)
		fmt.Fprintf(sb, "micromgr_network_transmit_errors_per_second{nic=%q} %.4f\n", label, txErr)
		fmt.Fprintf(sb, "micromgr_network_receive_drops_per_second{nic=%q} %.4f\n", label, rxDrop)
		fmt.Fprintf(sb, "micromgr_network_transmit_drops_per_second{nic=%q} %.4f\n", label, txDrop)
	}
	prevNet = cur
	prevNetTime = now
	netHasPrev = true
}

func max0(v float64) float64 {
	if v < 0 || v != v {
		return 0
	}
	return v
}

func writeTCPStates(sb *strings.Builder) {
	states := map[string]int{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			state := strings.ToUpper(f[3])
			// Map kernel TCP states to readable, low-cardinality labels.
			names := map[string]string{
				"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
				"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
				"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
			}
			name := names[state]
			if name == "" {
				name = "OTHER"
			}
			states[name]++
		}
	}
	for state, n := range states {
		fmt.Fprintf(sb, "micromgr_tcp_connections{state=%q} %d\n", state, n)
	}
	if len(states) == 0 {
		fmt.Fprintf(sb, "micromgr_tcp_connections{state=\"LISTEN\"} 0\n")
	}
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

func init() {
	_ = filepath.Separator
}
