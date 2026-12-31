//go:build linux

package helper

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type linuxOps struct {
	policy    Policy
	docker    *http.Client
	mu        sync.Mutex
	prevCPU   map[int]procCPU
	userCache map[string]string
}

type procCPU struct {
	ticks float64
	at    time.Time
}

func platformOps(p Policy) Ops {
	sock := p.DockerSocket
	if sock == "" {
		sock = "/var/run/docker.sock"
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 2 * time.Second}
		return d.DialContext(ctx, "unix", sock)
	}}
	return &linuxOps{policy: p, docker: &http.Client{Transport: tr, Timeout: 10 * time.Second}, prevCPU: map[int]procCPU{}, userCache: map[string]string{}}
}

func runCmd(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if len(text) > 64*1024 {
		text = text[:64*1024] + "\n...[truncated]"
	}
	return text, err
}

func readKV(path string) map[string]string {
	out := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.Index(line, "="); idx > 0 {
			out[line[:idx]] = strings.Trim(strings.TrimSpace(line[idx+1:]), `"`)
		}
	}
	return out
}

func (o *linuxOps) HostInfo(ctx context.Context) (any, error) {
	hostname, _ := os.Hostname()
	osInfo := readKV("/etc/os-release")
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	bootID, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	cpuModel := ""
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(strings.ToLower(line), "model name") {
				if i := strings.Index(line, ":"); i >= 0 {
					cpuModel = strings.TrimSpace(line[i+1:])
				}
				break
			}
		}
	}
	var ips []string
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
				if v4 := n.IP.To4(); v4 != nil {
					ips = append(ips, v4.String())
				}
			}
		}
	}
	return map[string]any{
		"hostname": hostname, "os": osInfo["PRETTY_NAME"], "kernel": strings.TrimSpace(string(kernel)),
		"arch": runtime.GOARCH, "cpu_model": cpuModel, "cpu_cores": runtime.NumCPU(),
		"mem_bytes": readMemTotal(), "ip_addresses": ips, "boot_id": strings.TrimSpace(string(bootID)),
	}, nil
}

func readMemTotal() int64 {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				n, _ := strconv.ParseInt(f[1], 10, 64)
				return n * 1024
			}
		}
	}
	return 0
}

func (o *linuxOps) Diagnostics(ctx context.Context) (any, error) {
	hi, _ := o.HostInfo(ctx)
	load, _ := os.ReadFile("/proc/loadavg")
	services, _ := o.ServicesList(ctx)
	containers, _ := o.ContainersList(ctx)
	return map[string]any{
		"summary": "只读诊断采集完成", "host": hi, "loadavg": strings.TrimSpace(string(load)),
		"services": services, "containers": containers, "collected_at": time.Now().UTC(),
	}, nil
}

func (o *linuxOps) ServicesList(ctx context.Context) (any, error) {
	path, err := exec.LookPath("systemctl")
	if err != nil {
		return map[string]any{"available": false, "services": []any{}, "message": "systemctl not found"}, nil
	}
	out, err := runCmd(ctx, 8*time.Second, path, "list-units", "--type=service", "--all", "--no-pager", "--plain", "--no-legend")
	if err != nil {
		return map[string]any{"available": false, "services": []any{}, "message": strings.TrimSpace(out)}, nil
	}
	type svc struct {
		Unit        string `json:"unit"`
		Load        string `json:"load"`
		Active      string `json:"active"`
		Sub         string `json:"sub"`
		Description string `json:"description"`
	}
	items := []svc{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || strings.HasPrefix(f[0], "●") {
			if strings.HasPrefix(f[0], "●") && len(f) >= 5 {
				f = f[1:]
			} else {
				continue
			}
		}
		desc := ""
		if len(f) > 4 {
			desc = strings.Join(f[4:], " ")
		}
		items = append(items, svc{Unit: f[0], Load: f[1], Active: f[2], Sub: f[3], Description: desc})
		if len(items) >= 300 {
			break
		}
	}
	return map[string]any{"available": true, "services": items}, nil
}

func (o *linuxOps) ServiceAction(ctx context.Context, unit, action string) (any, error) {
	path, err := exec.LookPath("systemctl")
	if err != nil {
		return nil, codeErr("helper_unavailable", "systemctl not found on this host")
	}
	out, err := runCmd(ctx, 20*time.Second, path, action, unit)
	if err != nil {
		return nil, codeErr("service_action_failed", strings.TrimSpace(out)+": "+err.Error())
	}
	active := "unknown"
	for i := 0; i < 10; i++ {
		st, _ := runCmd(ctx, 3*time.Second, path, "is-active", unit)
		active = strings.TrimSpace(st)
		if (action == "stop" && active == "inactive") || (action != "stop" && active == "active") {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return map[string]any{"ok": true, "unit": unit, "action": action, "active": active, "output": strings.TrimSpace(out)}, nil
}

type dockerContainer struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Health  string `json:"health"`
	Created int64  `json:"created"`
	Ports   []any  `json:"ports"`
}

func (o *linuxOps) dockerAvailable() bool {
	if _, err := os.Stat(o.policy.DockerSocket); err != nil {
		return false
	}
	return true
}

func (o *linuxOps) ContainersList(ctx context.Context) (any, error) {
	if !o.dockerAvailable() {
		return map[string]any{"available": false, "containers": []any{}, "message": "docker socket not found (helper cannot read it)"}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.docker.Do(req)
	if err != nil {
		return map[string]any{"available": false, "containers": []any{}, "message": "docker socket unavailable: " + err.Error()}, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return map[string]any{"available": false, "containers": []any{}, "message": fmt.Sprintf("docker HTTP %d", resp.StatusCode)}, nil
	}
	var raw []struct {
		ID     string            `json:"Id"`
		Names  []string          `json:"Names"`
		Image  string            `json:"Image"`
		State  string            `json:"State"`
		Status string            `json:"Status"`
		Labels map[string]string `json:"Labels"`
		Ports  []any             `json:"Ports"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]dockerContainer, 0, len(raw))
	for i, c := range raw {
		if i >= 300 {
			break
		}
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		out = append(out, dockerContainer{ID: c.ID, Name: name, Image: c.Image, State: c.State, Status: c.Status, Ports: c.Ports})
	}
	return map[string]any{"available": true, "containers": out}, nil
}

func (o *linuxOps) ContainerAction(ctx context.Context, id, action string) (any, error) {
	if !o.dockerAvailable() {
		return nil, codeErr("helper_unavailable", "docker socket not available")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/containers/"+id+"/"+action+"?t=5", nil)
	if err != nil {
		return nil, err
	}
	resp, err := o.docker.Do(req)
	if err != nil {
		return nil, codeErr("container_action_failed", err.Error())
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	if resp.StatusCode/100 != 2 {
		return nil, codeErr("container_action_failed", fmt.Sprintf("docker HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body))))
	}
	return map[string]any{"ok": true, "container_id": id, "action": action}, nil
}

func demuxDockerLogs(raw []byte) string {
	var sb strings.Builder
	i := 0
	for i+8 <= len(raw) {
		typ := raw[i]
		size := int(binary.BigEndian.Uint32(raw[i+4 : i+8]))
		i += 8
		if typ > 2 || size < 0 || i+size > len(raw) {
			// TTY stream (not multiplexed): append remainder.
			sb.Write(raw[i-8:])
			break
		}
		sb.Write(raw[i : i+size])
		i += size
	}
	return sb.String()
}

func (o *linuxOps) ContainerLogs(ctx context.Context, id string, lines int) (any, error) {
	if !o.dockerAvailable() {
		return nil, codeErr("helper_unavailable", "docker socket not available")
	}
	u := fmt.Sprintf("http://docker/containers/%s/logs?stdout=1&stderr=1&timestamps=1&tail=%d", id, lines)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := o.docker.Do(req)
	if err != nil {
		return nil, codeErr("logs_unavailable", err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, codeErr("logs_unavailable", fmt.Sprintf("docker HTTP %d", resp.StatusCode))
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	text := demuxDockerLogs(raw)
	if len(text) > 128*1024 {
		text = text[len(text)-128*1024:]
	}
	return map[string]any{"text": text, "lines": lines, "truncated": len(text) >= 128*1024}, nil
}

func (o *linuxOps) LogsTail(ctx context.Context, source, unit, container string, lines int) (any, error) {
	if source == "container" {
		return o.ContainerLogs(ctx, container, lines)
	}
	path, err := exec.LookPath("journalctl")
	if err != nil {
		return nil, codeErr("logs_unavailable", "journalctl not found on this host")
	}
	args := []string{"--no-pager", "-n", strconv.Itoa(lines), "-o", "short-iso"}
	if unit != "" {
		args = append(args, "-u", unit)
	}
	out, err := runCmd(ctx, 12*time.Second, path, args...)
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, codeErr("logs_unavailable", err.Error())
	}
	return map[string]any{"text": out, "lines": lines, "source": source, "unit": unit}, nil
}

func dirSize(path string) (int64, int) {
	var total int64
	count := 0
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if info, e := d.Info(); e == nil {
			total += info.Size()
			count++
		}
		if count > 50000 {
			return filepath.SkipAll
		}
		return nil
	})
	return total, count
}

func journalDiskUsage(ctx context.Context) int64 {
	path, err := exec.LookPath("journalctl")
	if err != nil {
		return 0
	}
	out, _ := runCmd(ctx, 5*time.Second, path, "--disk-usage")
	re := regexp.MustCompile(`take up ([0-9.]+)([KMGTP]?)`)
	m := re.FindStringSubmatch(out)
	if len(m) < 3 {
		return 0
	}
	v, _ := strconv.ParseFloat(m[1], 64)
	mult := map[string]float64{"": 1, "K": 1024, "M": 1024 * 1024, "G": 1024 * 1024 * 1024, "T": 1024 * 1024 * 1024 * 1024}
	return int64(v * mult[m[2]])
}

func cachePath(kind string) string {
	if kind == "dnf_cache" {
		return "/var/cache/dnf"
	}
	return "/var/cache/apt/archives"
}

func (o *linuxOps) CleanupPreview(ctx context.Context, kind string, days int) (any, error) {
	var bytesEst int64
	var files int
	switch kind {
	case "journald":
		bytesEst = journalDiskUsage(ctx)
	case "apt_cache", "dnf_cache":
		bytesEst, files = dirSize(cachePath(kind))
	default:
		return nil, codeErr("validation_failed", "unsupported cleanup kind")
	}
	return map[string]any{"kind": kind, "days": days, "bytes_est": bytesEst, "files": files},
		nil
}

func (o *linuxOps) CleanupExecute(ctx context.Context, kind string, days int) (any, error) {
	var before int64
	switch kind {
	case "journald":
		before = journalDiskUsage(ctx)
	case "apt_cache", "dnf_cache":
		before, _ = dirSize(cachePath(kind))
	default:
		return nil, codeErr("validation_failed", "unsupported cleanup kind")
	}
	var name string
	var args []string
	switch kind {
	case "journald":
		name, args = "journalctl", []string{fmt.Sprintf("--vacuum-time=%dd", days)}
	case "apt_cache":
		name, args = "apt-get", []string{"-y", "clean"}
	case "dnf_cache":
		name, args = "dnf", []string{"-y", "clean", "all"}
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, codeErr("helper_unavailable", name+" not found")
	}
	out, execErr := runCmd(ctx, 90*time.Second, path, args...)
	if execErr != nil {
		return nil, codeErr("cleanup_failed", strings.TrimSpace(out)+": "+execErr.Error())
	}
	var after int64
	if kind == "journald" {
		after = journalDiskUsage(ctx)
	} else {
		after, _ = dirSize(cachePath(kind))
	}
	freed := before - after
	if freed < 0 {
		freed = 0
	}
	return map[string]any{"ok": true, "kind": kind, "days": days, "bytes_before": before, "bytes_after": after, "bytes_freed": freed, "output": strings.TrimSpace(out)}, nil
}

// ---- process snapshot ----

var sensitiveArgRE = regexp.MustCompile(`(?i)(password|passwd|pwd|token|secret|api[-_]?key|authorization|passphrase)(=|\s+)[^\s"']+`)
var containerIDInCgroup = regexp.MustCompile(`(?:docker|containerd|kubepods)[^/]*[/-]([a-f0-9]{12,64})`)
var unitInCgroup = regexp.MustCompile(`([A-Za-z0-9_.@-]+\.service)`)

func maskCmdline(cmd string) string {
	cmd = strings.TrimSpace(strings.ReplaceAll(cmd, "\x00", " "))
	return sensitiveArgRE.ReplaceAllString(cmd, "$1$2***")
}

func protectedProcess(pid, ppid int, name, cmdline string) bool {
	if pid <= 1 || ppid == 2 || strings.TrimSpace(cmdline) == "" {
		return true
	}
	lower := strings.ToLower(name)
	for _, p := range []string{"systemd", "sshd", "micromgr-agent", "micromgr-helper", "init", "kthreadd"} {
		if lower == p {
			return true
		}
	}
	if pid == os.Getpid() || ppid == os.Getpid() {
		return true
	}
	return false
}

func decodeProcAddr(hexAddr string, v6 bool) string {
	parts := strings.Split(hexAddr, ":")
	if len(parts) != 2 {
		return ""
	}
	ipHex := parts[0]
	raw, err := hex.DecodeString(ipHex)
	if err != nil {
		return ""
	}
	if !v6 {
		if len(raw) != 4 {
			return ""
		}
		// /proc stores IPv4 in host byte order (little-endian on x86).
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String()
	}
	if len(raw) != 16 {
		return ""
	}
	// Each 32-bit word is little-endian.
	out := make(net.IP, 16)
	for i := 0; i < 16; i += 4 {
		out[i], out[i+1], out[i+2], out[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	return out.String()
}

func decodeProcPort(hexPort string) int {
	n, _ := strconv.ParseInt(hexPort, 16, 32)
	return int(n)
}

type procNetEntry struct {
	Proto   string
	LocalIP string
	LocalPt int
	RemIP   string
	RemPt   int
	State   string
	Inode   string
}

func readProcNet(path, proto string, v6 bool) []procNetEntry {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []procNetEntry
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		l := strings.Split(fields[1], ":")
		r := strings.Split(fields[2], ":")
		if len(l) != 2 || len(r) != 2 {
			continue
		}
		port, _ := strconv.ParseInt(l[1], 16, 32)
		rport, _ := strconv.ParseInt(r[1], 16, 32)
		out = append(out, procNetEntry{
			Proto: proto, LocalIP: decodeProcAddr(fields[1], v6), LocalPt: int(port),
			RemIP: decodeProcAddr(fields[2], v6), RemPt: int(rport),
			State: fields[3], Inode: fields[9],
		})
		if len(out) >= 5000 {
			break
		}
	}
	return out
}

func socketInodesByPID() (byInode map[string]int, byPID map[int][]string) {
	byInode = map[string]int{}
	byPID = map[int][]string{}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		fds, err := os.ReadDir(filepath.Join("/proc", e.Name(), "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join("/proc", e.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			byInode[inode] = pid
			byPID[pid] = append(byPID[pid], inode)
		}
	}
	return
}

func readBootTime() int64 {
	raw, err := os.ReadFile("/proc/stat")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "btime ") {
				n, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
				return n
			}
		}
	}
	return 0
}

func readUptime() float64 {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(raw))
	if len(f) == 0 {
		return 0
	}
	v, _ := strconv.ParseFloat(f[0], 64)
	return v
}

func parseProcStat(pidDir string) (comm, state string, ppid int, utime, stime float64, threads int, startTicks int64, ok bool) {
	raw, err := os.ReadFile(filepath.Join(pidDir, "stat"))
	if err != nil {
		return
	}
	s := string(raw)
	open := strings.IndexByte(s, '(')
	close := strings.LastIndexByte(s, ')')
	if open < 0 || close < open || close+2 > len(s) {
		return
	}
	comm = s[open+1 : close]
	f := strings.Fields(s[close+2:])
	if len(f) < 22 {
		return
	}
	state = f[0]
	ppid, _ = strconv.Atoi(f[1])
	utime, _ = strconv.ParseFloat(f[11], 64)
	stime, _ = strconv.ParseFloat(f[12], 64)
	threads, _ = strconv.Atoi(f[17])
	startTicks, _ = strconv.ParseInt(f[19], 10, 64)
	ok = true
	return
}

func (o *linuxOps) ProcessList(ctx context.Context, limit int) (any, error) {
	now := time.Now()
	uptime := readUptime()
	btime := readBootTime()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	_, byPID := socketInodesByPID()
	listeners := map[string]procNetEntry{}
	for _, e := range readProcNet("/proc/net/tcp", "tcp", false) {
		if e.State == "0A" {
			listeners[e.Inode] = e
		}
	}
	for _, e := range readProcNet("/proc/net/tcp6", "tcp6", true) {
		if e.State == "0A" {
			listeners[e.Inode] = e
		}
	}
	type procInfo struct {
		PID        int     `json:"pid"`
		PPID       int     `json:"ppid"`
		User       string  `json:"user"`
		State      string  `json:"state"`
		Name       string  `json:"name"`
		CmdMasked  string  `json:"cmd_masked"`
		CPUPct     float64 `json:"cpu_pct"`
		RSSBytes   int64   `json:"rss_bytes"`
		Threads    int     `json:"threads"`
		StartedAt  string  `json:"started_at"`
		RuntimeSec float64 `json:"runtime_seconds"`
		StartTicks int64   `json:"start_ticks"`
		Unit       string  `json:"unit"`
		Container  string  `json:"container"`
		Ports      []int   `json:"ports"`
		Cgroup     string  `json:"cgroup"`
		Protected  bool    `json:"protected"`
		Status     string  `json:"status,omitempty"`
	}
	var procs []procInfo
	threadTotal, zombieCount := 0, 0
	pageSize := int64(os.Getpagesize())
	o.mu.Lock()
	prev := o.prevCPU
	newPrev := map[int]procCPU{}
	o.mu.Unlock()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", e.Name())
		comm, state, ppid, ut, st, threads, startTicks, ok := parseProcStat(dir)
		if !ok {
			continue
		}
		cmdRaw, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
		cmdline := strings.ReplaceAll(string(cmdRaw), "\x00", " ")
		cmdMasked := maskCmdline(cmdline)
		uid := ""
		if raw, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, "Uid:") {
					f := strings.Fields(line)
					if len(f) >= 2 {
						uid = f[1]
					}
					break
				}
			}
			if zb, err := os.ReadFile(filepath.Join(dir, "statm")); err == nil {
				_ = zb
			}
		}
		o.mu.Lock()
		uname := o.userCache[uid]
		o.mu.Unlock()
		if uname == "" && uid != "" {
			if u, err := user.LookupId(uid); err == nil {
				uname = u.Username
				o.mu.Lock()
				o.userCache[uid] = uname
				o.mu.Unlock()
			}
		}
		if uname == "" {
			uname = uid
		}
		rssBytes := int64(0)
		if raw, err := os.ReadFile(filepath.Join(dir, "statm")); err == nil {
			f := strings.Fields(string(raw))
			if len(f) > 1 {
				rssPages, _ := strconv.ParseInt(f[1], 10, 64)
				rssBytes = rssPages * pageSize
			}
		}
		ticks := ut + st
		cpuPct := 0.0
		if p, ok := prev[pid]; ok {
			dt := now.Sub(p.at).Seconds()
			if dt > 0.1 && ticks >= p.ticks {
				// Linux USER_HZ is 100 on supported targets.
				cpuPct = (ticks - p.ticks) / 100.0 / dt * 100.0
				if cpuPct > 100 {
					cpuPct = 100
				}
			}
		}
		newPrev[pid] = procCPU{ticks: ticks, at: now}
		cgRaw, _ := os.ReadFile(filepath.Join(dir, "cgroup"))
		cgroup := strings.TrimSpace(string(cgRaw))
		if len(cgroup) > 256 {
			cgroup = cgroup[:256]
		}
		unit, container := "", ""
		if m := containerIDInCgroup.FindStringSubmatch(cgroup); len(m) > 1 {
			container = m[1]
		}
		if m := unitInCgroup.FindStringSubmatch(cgroup); len(m) > 1 {
			unit = m[1]
		}
		ports := []int{}
		for _, inode := range byPID[pid] {
			if le, ok := listeners[inode]; ok {
				ports = append(ports, le.LocalPt)
			}
		}
		started := time.Unix(btime+startTicks/100, 0).UTC()
		runSec := uptime - float64(startTicks)/100
		if runSec < 0 {
			runSec = 0
		}
		if state == "Z" {
			zombieCount++
		}
		threadTotal += threads
		procs = append(procs, procInfo{
			PID: pid, PPID: ppid, User: uname, State: state, Name: comm, CmdMasked: cmdMasked,
			CPUPct: cpuPct, RSSBytes: rssBytes, Threads: threads, StartedAt: started.Format(time.RFC3339),
			RuntimeSec: runSec, StartTicks: startTicks, Unit: unit, Container: container, Ports: ports,
			Cgroup: cgroup, Protected: protectedProcess(pid, ppid, comm, cmdline),
		})
		if len(procs) >= limit {
			break
		}
	}
	o.mu.Lock()
	o.prevCPU = newPrev
	o.mu.Unlock()
	sort.Slice(procs, func(i, j int) bool { return procs[i].CPUPct > procs[j].CPUPct })
	return map[string]any{
		"processes": procs, "sampled_at": now.UTC().Format(time.RFC3339), "process_count": len(procs),
		"thread_count": threadTotal, "zombie_count": zombieCount, "collector": "procfs", "truncated": len(procs) >= limit,
	}, nil
}

func (o *linuxOps) ProcessSignal(ctx context.Context, pid int, startTime int64) (any, error) {
	if pid <= 1 {
		return nil, codeErr("protected_process", "PID 1 and kernel threads cannot be signalled")
	}
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	comm, _, ppid, _, _, _, startTicks, ok := parseProcStat(dir)
	if !ok {
		return nil, codeErr("process_not_found", "process no longer exists")
	}
	if startTicks != startTime {
		return nil, codeErr("pid_reused", "PID start_time changed; refusing to signal a reused PID")
	}
	cmdRaw, _ := os.ReadFile(filepath.Join(dir, "cmdline"))
	cmdline := strings.ReplaceAll(string(cmdRaw), "\x00", " ")
	if protectedProcess(pid, ppid, comm, cmdline) {
		return nil, codeErr("protected_process", "process is protected and cannot be terminated")
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return nil, codeErr("process_signal_failed", err.Error())
	}
	return map[string]any{"ok": true, "pid": pid, "signal": "SIGTERM", "name": comm}, nil
}

func (o *linuxOps) NetworkPorts(ctx context.Context) (any, error) {
	var entries []procNetEntry
	entries = append(entries, readProcNet("/proc/net/tcp", "tcp", false)...)
	entries = append(entries, readProcNet("/proc/net/tcp6", "tcp6", true)...)
	entries = append(entries, readProcNet("/proc/net/udp", "udp", false)...)
	entries = append(entries, readProcNet("/proc/net/udp6", "udp6", true)...)
	byInode, _ := socketInodesByPID()
	type portInfo struct {
		Proto     string `json:"proto"`
		Bind      string `json:"bind_addr"`
		Port      int    `json:"port"`
		PID       int    `json:"pid"`
		Process   string `json:"process_name"`
		Container string `json:"container_id"`
	}
	seen := map[string]bool{}
	out := []portInfo{}
	for _, e := range entries {
		isListen := (strings.HasPrefix(e.Proto, "tcp") && e.State == "0A") || (strings.HasPrefix(e.Proto, "udp") && e.RemPt == 0)
		if !isListen {
			continue
		}
		// Only expose wildcard or non-loopback listeners by default? Keep all
		// listeners including loopback so the server can mark them local-only.
		key := fmt.Sprintf("%s|%s|%d", e.Proto, e.LocalIP, e.LocalPt)
		if seen[key] {
			continue
		}
		seen[key] = true
		pi := portInfo{Proto: strings.TrimSuffix(e.Proto, "6"), Bind: e.LocalIP, Port: e.LocalPt}
		if pid, ok := byInode[e.Inode]; ok {
			pi.PID = pid
			if comm, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); err == nil {
				pi.Process = strings.TrimSpace(string(comm))
			}
		}
		out = append(out, pi)
		if len(out) >= 500 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return map[string]any{"ports": out}, nil
}

func (o *linuxOps) NetworkFlows(ctx context.Context, limit int) (any, error) {
	now := time.Now().UTC()
	byInode, _ := socketInodesByPID()
	listen := map[int]bool{}
	var all []procNetEntry
	for _, p := range []struct {
		path, proto string
		v6          bool
	}{
		{"/proc/net/tcp", "tcp", false}, {"/proc/net/tcp6", "tcp6", true},
	} {
		entries := readProcNet(p.path, p.proto, p.v6)
		for _, e := range entries {
			if e.State == "0A" {
				listen[e.LocalPt] = true
			}
			if e.State != "0A" && e.State != "07" && !(e.RemIP == "0.0.0.0" || e.RemIP == "::") {
				all = append(all, e)
			}
		}
	}
	hostIPs := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				hostIPs[n.IP.String()] = true
			}
		}
	}
	type flow struct {
		ID                                       string `json:"id"`
		Direction                                string `json:"direction"`
		SrcIP                                    string `json:"src_ip"`
		SrcPort                                  int    `json:"src_port"`
		DstIP                                    string `json:"dst_ip"`
		DstPort                                  int    `json:"dst_port"`
		Proto                                    string `json:"proto"`
		State                                    string `json:"state"`
		PID                                      int    `json:"pid"`
		Process                                  string `json:"process_name"`
		Container                                string `json:"container_id"`
		PacketsIn, PacketsOut, BytesIn, BytesOut int64
		DurationMS                               int64   `json:"duration_ms"`
		RateBps                                  float64 `json:"rate_bps"`
		FirstSeenAt                              string  `json:"first_seen_at"`
		LastSeenAt                               string  `json:"last_seen_at"`
		Collector                                string  `json:"collector"`
	}
	out := []flow{}
	for _, e := range all {
		dir := "out"
		srcIP, srcPort, dstIP, dstPort := e.LocalIP, e.LocalPt, e.RemIP, e.RemPt
		if e.RemIP == "127.0.0.1" || e.RemIP == "::1" || hostIPs[e.RemIP] {
			if hostIPs[e.RemIP] && listen[e.LocalPt] && !listen[e.RemPt] {
				dir = "in"
				srcIP, srcPort, dstIP, dstPort = e.RemIP, e.RemPt, e.LocalIP, e.LocalPt
			} else if e.RemIP == "127.0.0.1" || e.RemIP == "::1" {
				dir = "loop"
			}
		} else if listen[e.LocalPt] {
			dir = "in"
			srcIP, srcPort, dstIP, dstPort = e.RemIP, e.RemPt, e.LocalIP, e.LocalPt
		}
		pid := byInode[e.Inode]
		process := ""
		if pid > 0 {
			if b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm")); err == nil {
				process = strings.TrimSpace(string(b))
			}
		}
		stateName := map[string]string{"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "06": "TIME_WAIT", "08": "CLOSE_WAIT"}[e.State]
		if stateName == "" {
			stateName = e.State
		}
		id := fmt.Sprintf("%s|%s|%d|%s|%d|%s", e.Proto, srcIP, srcPort, dstIP, dstPort, e.State)
		out = append(out, flow{
			ID: id, Direction: dir, SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstPort: dstPort,
			Proto: strings.TrimSuffix(e.Proto, "6"), State: stateName, PID: pid, Process: process,
			FirstSeenAt: now.Format(time.RFC3339), LastSeenAt: now.Format(time.RFC3339), Collector: "procfs",
		})
		if len(out) >= limit {
			break
		}
	}
	return map[string]any{"flows": out, "sampled_at": now.Format(time.RFC3339), "collector": "procfs"}, nil
}

func (o *linuxOps) ThreatSignals(ctx context.Context) (any, error) {
	base := map[string]any{"available": false, "sshd_failures": 0, "message": "宿主未提供可读的 sshd/DNS 日志源", "collected_at": time.Now().UTC()}
	for _, path := range []string{"/var/log/auth.log", "/var/log/secure"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := string(raw)
		if len(text) > 256*1024 {
			text = text[len(text)-256*1024:]
		}
		fails := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, "Failed password") {
				fails++
			}
		}
		base["available"] = true
		base["sshd_failures"] = fails
		base["message"] = "已读取本机日志尾部（只统计，不返回载荷）"
		break
	}
	return base, nil
}

func (o *linuxOps) PortACLStatus(ctx context.Context) (any, error) {
	if _, err := exec.LookPath("nft"); err != nil {
		return map[string]any{"available": false, "revision": 0, "ruleset_hash": "", "message": "nft not installed"}, nil
	}
	out, err := runCmd(ctx, 5*time.Second, "nft", "list", "table", "inet", "micromgr_port_acl")
	if err != nil {
		return map[string]any{"available": false, "revision": 0, "ruleset_hash": "", "message": strings.TrimSpace(out)}, nil
	}
	return map[string]any{"available": true, "revision": 0, "ruleset_hash": "", "ruleset": out}, nil
}

func (o *linuxOps) PortACLApply(ctx context.Context, policy map[string]any) (any, error) {
	return nil, codeErr("acl_not_ready", "port ACL apply is implemented in the M2b milestone")
}

var _ = errors.New
