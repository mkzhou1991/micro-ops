package agent

import (
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var safeLabelRE = regexp.MustCompile(`^[A-Za-z0-9_.:@/-]+$`)

func clampPct(v float64) float64 {
	if v != v || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func max0(v float64) float64 {
	if v < 0 || v != v {
		return 0
	}
	return v
}

// This file contains pure parsers for Linux /proc and /sys text formats. They
// have no build constraint so they can be unit-tested on any platform.

type cpuLine struct {
	user, nice, system, idle, iowait, irq, softirq, steal, guest, guestNice float64
}

var cpuNameRE = regexp.MustCompile(`^cpu[0-9]+$`)

func parseCPULines(raw string) map[string]cpuLine {
	out := map[string]cpuLine{}
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "cpu") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 9 {
			continue
		}
		name := f[0]
		if name != "cpu" && !cpuNameRE.MatchString(name) {
			continue
		}
		v := make([]float64, 10)
		for i := 0; i < 10 && i+1 < len(f); i++ {
			n, err := strconv.ParseFloat(f[i+1], 64)
			if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
				n = 0
			}
			v[i] = n
		}
		out[name] = cpuLine{
			user: v[0], nice: v[1], system: v[2], idle: v[3], iowait: v[4],
			irq: v[5], softirq: v[6], steal: v[7], guest: v[8], guestNice: v[9],
		}
	}
	return out
}

type coreCPUUsage struct {
	CPU   string
	Usage float64
}

type cpuComputation struct {
	UsagePercent float64
	Modes        map[string]float64
	Cores        []coreCPUUsage
}

var cpuModeOrder = []string{"user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"}

func cpuDeltaPercent(cur, prev cpuLine) (total float64, vals map[string]float64) {
	d := func(a, b float64) float64 {
		x := a - b
		if x < 0 || math.IsNaN(x) {
			return 0
		}
		return x
	}
	du := d(cur.user, prev.user)
	dn := d(cur.nice, prev.nice)
	ds := d(cur.system, prev.system)
	di := d(cur.idle, prev.idle)
	diw := d(cur.iowait, prev.iowait)
	dirq := d(cur.irq, prev.irq)
	dsq := d(cur.softirq, prev.softirq)
	dst := d(cur.steal, prev.steal)
	total = du + dn + ds + di + diw + dirq + dsq + dst
	return total, map[string]float64{
		"user": du, "nice": dn, "system": ds, "idle": di, "iowait": diw,
		"irq": dirq, "softirq": dsq, "steal": dst,
	}
}

// computeCPUPercents derives aggregate mode percentages and per-core usage
// from consecutive /proc/stat snapshots. Deltas are clamped at zero so a
// counter reset (reboot/hotplug) never yields negative or >100 percentages.
func computeCPUPercents(prev, cur map[string]cpuLine) cpuComputation {
	res := cpuComputation{Modes: map[string]float64{}}
	for _, m := range cpuModeOrder {
		res.Modes[m] = 0
	}
	curAgg, okCur := cur["cpu"]
	prevAgg, okPrev := prev["cpu"]
	if okCur && okPrev {
		total, vals := cpuDeltaPercent(curAgg, prevAgg)
		if total > 0 {
			for _, m := range cpuModeOrder {
				res.Modes[m] = clampPct(vals[m] / total * 100)
			}
			idle := dNonNeg(curAgg.idle, prevAgg.idle) + dNonNeg(curAgg.iowait, prevAgg.iowait)
			res.UsagePercent = clampPct((1 - idle/total) * 100)
		}
	}
	// Sort core names numerically so exposition order is deterministic.
	names := make([]string, 0)
	for name := range cur {
		if name == "cpu" {
			continue
		}
		if _, ok := prev[name]; ok {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		a, _ := strconv.Atoi(strings.TrimPrefix(names[i], "cpu"))
		b, _ := strconv.Atoi(strings.TrimPrefix(names[j], "cpu"))
		return a < b
	})
	for _, name := range names {
		total, vals := cpuDeltaPercent(cur[name], prev[name])
		if total <= 0 {
			continue
		}
		idle := vals["idle"] + vals["iowait"]
		res.Cores = append(res.Cores, coreCPUUsage{
			CPU: strings.TrimPrefix(name, "cpu"), Usage: clampPct((1 - idle/total) * 100),
		})
	}
	return res
}

func dNonNeg(a, b float64) float64 {
	if a < b || math.IsNaN(a-b) {
		return 0
	}
	return a - b
}

func parseMeminfo(raw string) map[string]float64 {
	out := map[string]float64{}
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		f := strings.Fields(parts[1])
		if len(f) == 0 {
			continue
		}
		n, err := strconv.ParseFloat(f[0], 64)
		if err != nil || math.IsNaN(n) || n < 0 {
			continue
		}
		if len(f) > 1 && f[1] == "kB" {
			n *= 1024
		}
		out[parts[0]] = n
	}
	return out
}

func unescapeMountPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) &&
			s[i+1] >= '0' && s[i+1] <= '7' && s[i+2] >= '0' && s[i+2] <= '7' && s[i+3] >= '0' && s[i+3] <= '7' {
			v := (int(s[i+1]-'0') << 6) | (int(s[i+2]-'0') << 3) | int(s[i+3]-'0')
			b.WriteByte(byte(v))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

type mountEntry struct {
	Device     string
	Mountpoint string
	FSType     string
	ReadOnly   bool
}

var pseudoFSTypes = map[string]bool{
	"autofs": true, "binfmt_misc": true, "bpf": true, "cgroup": true, "cgroup2": true,
	"configfs": true, "debugfs": true, "devpts": true, "devtmpfs": true, "efivarfs": true,
	"fusectl": true, "hugetlbfs": true, "mqueue": true, "nsfs": true, "proc": true,
	"pstore": true, "ramfs": true, "rpc_pipefs": true, "securityfs": true, "sysfs": true,
	"tracefs": true, "tmpfs": true, "rootfs": true,
}

var skippedMountPrefixes = []string{
	"/proc", "/sys", "/dev", "/run", "/var/lib/docker", "/var/lib/kubelet", "/var/lib/containers", "/snap",
}

func parseMountEntries(raw string) []mountEntry {
	out := make([]mountEntry, 0, 64)
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		opts := "," + f[3] + ","
		ro := strings.Contains(opts, ",ro,")
		out = append(out, mountEntry{
			Device: f[0], Mountpoint: unescapeMountPath(f[1]), FSType: f[2], ReadOnly: ro,
		})
	}
	return out
}

// filterMountEntries keeps real, readable filesystems and drops pseudo filesystems,
// container overlay mounts and runtime trees to bound label cardinality.
func filterMountEntries(entries []mountEntry) []mountEntry {
	seen := map[string]bool{}
	out := make([]mountEntry, 0, len(entries))
	for _, e := range entries {
		if e.Mountpoint == "" || !strings.HasPrefix(e.Mountpoint, "/") {
			continue
		}
		if pseudoFSTypes[e.FSType] {
			continue
		}
		if e.FSType == "overlay" && e.Mountpoint != "/" {
			continue
		}
		skip := false
		for _, p := range skippedMountPrefixes {
			if e.Mountpoint == p || strings.HasPrefix(e.Mountpoint, p+"/") {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		if len(e.Device) > 128 || len(e.Mountpoint) > 128 || len(e.FSType) > 32 {
			continue
		}
		key := e.Device + "\x00" + e.Mountpoint
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Mountpoint == "/") != (out[j].Mountpoint == "/") {
			return out[i].Mountpoint == "/"
		}
		return out[i].Mountpoint < out[j].Mountpoint
	})
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

type diskIOStat struct {
	Device        string
	Reads         float64
	ReadBytes     float64
	ReadSeconds   float64
	Writes        float64
	WrittenBytes  float64
	WriteSeconds  float64
	InProgress    float64
	IOTimeSeconds float64
}

var wholeBlockRE = regexp.MustCompile(`^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|dm-[0-9]+|md[0-9]+|mmcblk[0-9]+|cciss!c[0-9]+d[0-9]+)$`)

func parseDiskStats(raw string, wholeDevices map[string]bool) []diskIOStat {
	out := make([]diskIOStat, 0, 16)
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 14 {
			continue
		}
		name := f[2]
		if len(wholeDevices) > 0 {
			if !wholeDevices[name] {
				continue
			}
		} else if !wholeBlockRE.MatchString(name) {
			continue
		}
		num := func(i int) float64 {
			n, err := strconv.ParseFloat(f[i], 64)
			if err != nil || n < 0 || math.IsNaN(n) {
				return 0
			}
			return n
		}
		out = append(out, diskIOStat{
			Device: name,
			Reads:  num(3), ReadBytes: num(5) * 512, ReadSeconds: num(6) / 1000,
			Writes: num(7), WrittenBytes: num(9) * 512, WriteSeconds: num(10) / 1000,
			InProgress: num(11), IOTimeSeconds: num(12) / 1000,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Device < out[j].Device })
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

var skippedNICPrefixes = []string{
	"veth", "docker", "virbr", "cali", "flannel", "cni", "kube-ipvs", "dummy", "tunl", "sit", "ip6tnl",
}

func includeInterface(name string) bool {
	if !safeLabelRE.MatchString(name) {
		return false
	}
	for _, p := range skippedNICPrefixes {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	return true
}

func parseNetDev(raw string) map[string]netCounters {
	out := map[string]netCounters{}
	for i, line := range strings.Split(raw, "\n") {
		if i < 2 || !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		name := strings.TrimSpace(parts[0])
		if !includeInterface(name) {
			continue
		}
		f := strings.Fields(parts[1])
		if len(f) < 16 {
			continue
		}
		num := func(idx int) float64 {
			n, err := strconv.ParseFloat(f[idx], 64)
			if err != nil || n < 0 || math.IsNaN(n) {
				return 0
			}
			return n
		}
		out[name] = netCounters{
			rxBytes: num(0), rxPackets: num(1), rxErrors: num(2), rxDrops: num(3),
			txBytes: num(8), txPackets: num(9), txErrors: num(10), txDrops: num(11),
		}
	}
	return out
}

func sortedNetNames(m map[string]netCounters) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if (names[i] == "lo") != (names[j] == "lo") {
			return names[j] == "lo"
		}
		return names[i] < names[j]
	})
	if len(names) > 32 {
		names = names[:32]
	}
	return names
}

// parseSockstat returns metrics keyed like "sockets_used", "TCP_inuse".
func parseSockstat(raw string) map[string]float64 {
	out := map[string]float64{}
	for _, line := range strings.Split(raw, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		prefix := strings.TrimSpace(parts[0])
		f := strings.Fields(parts[1])
		for i := 0; i+1 < len(f); i += 2 {
			n, err := strconv.ParseFloat(f[i+1], 64)
			if err != nil || n < 0 || math.IsNaN(n) {
				continue
			}
			out[prefix+"_"+f[i]] = n
		}
	}
	return out
}

var tcpStateNames = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}

var tcpStateOrder = []string{
	"CLOSE", "CLOSE_WAIT", "CLOSING", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2",
	"LAST_ACK", "LISTEN", "SYN_RECV", "SYN_SENT", "TIME_WAIT", "OTHER",
}

func parseTCPStates(contents ...string) map[string]int {
	states := map[string]int{}
	for _, raw := range contents {
		for i, line := range strings.Split(raw, "\n") {
			if i == 0 || strings.TrimSpace(line) == "" {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 4 {
				continue
			}
			name := tcpStateNames[strings.ToUpper(f[3])]
			if name == "" {
				name = "OTHER"
			}
			states[name]++
		}
	}
	return states
}

func parseFirstFloat(raw string) (float64, bool) {
	f := strings.Fields(raw)
	if len(f) == 0 {
		return 0, false
	}
	n, err := strconv.ParseFloat(f[0], 64)
	if err != nil || n < 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, false
	}
	return n, true
}

// parseProcStatTotals extracts scalar counters from /proc/stat.
func parseProcStatTotals(raw string) map[string]float64 {
	out := map[string]float64{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "btime", "processes", "procs_running", "procs_blocked", "ctxt", "intr":
			n, err := strconv.ParseFloat(f[1], 64)
			if err == nil && n >= 0 {
				out[f[0]] = n
			}
		}
	}
	return out
}
