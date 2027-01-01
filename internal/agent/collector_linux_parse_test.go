package agent

import (
	"math"
	"testing"
)

const sampleProcStat = `cpu  1000 10 300 6000 50 0 20 5 0 0
cpu0 500 5 150 3000 25 0 10 2 0 0
cpu1 500 5 150 3000 25 0 10 3 0 0
intr 123456 0 0
ctxt 789012
btime 1700000000
processes 4567
procs_running 2
procs_blocked 1
`

func TestParseCPULinesAndPercents(t *testing.T) {
	prev := parseCPULines(sampleProcStat)
	if len(prev) != 3 {
		t.Fatalf("want aggregate + 2 cores, got %d", len(prev))
	}
	nextRaw := `cpu  1100 10 400 6700 50 0 20 5 0 0
cpu0 550 5 200 3300 25 0 10 2 0 0
cpu1 550 5 200 3400 25 0 10 3 0 0
`
	cur := parseCPULines(nextRaw)
	comp := computeCPUPercents(prev, cur)
	// Aggregate delta: user 100, sys 100, idle 700, total 900 => usage 22.22%.
	if math.Abs(comp.UsagePercent-22.2222) > 0.01 {
		t.Fatalf("usage = %v", comp.UsagePercent)
	}
	if math.Abs(comp.Modes["idle"]-700.0/9.0) > 0.01 || math.Abs(comp.Modes["user"]-100.0/9.0) > 0.01 {
		t.Fatalf("modes = %v", comp.Modes)
	}
	if len(comp.Cores) != 2 || math.Abs(comp.Cores[0].Usage-25) > 0.01 || math.Abs(comp.Cores[1].Usage-20) > 0.01 || comp.Cores[0].CPU != "0" {
		t.Fatalf("cores = %+v", comp.Cores)
	}
}

func TestParseCPUCounterResetClamps(t *testing.T) {
	prev := parseCPULines("cpu 1000 0 100 1000 0 0 0 0\n")
	cur := parseCPULines("cpu 10 0 1 10 0 0 0 0\n")
	comp := computeCPUPercents(prev, cur)
	if comp.UsagePercent != 0 || comp.Modes["user"] != 0 {
		t.Fatalf("counter reset should yield zero, got %+v", comp)
	}
}

func TestParseProcStatTotals(t *testing.T) {
	totals := parseProcStatTotals(sampleProcStat)
	for k, want := range map[string]float64{
		"intr": 123456, "ctxt": 789012, "btime": 1700000000, "processes": 4567,
		"procs_running": 2, "procs_blocked": 1,
	} {
		if totals[k] != want {
			t.Errorf("%s = %v, want %v", k, totals[k], want)
		}
	}
}

func TestParseMeminfo(t *testing.T) {
	vals := parseMeminfo("MemTotal:       16384000 kB\nMemFree:         1000000 kB\nSwapTotal:       0 kB\nDirectMap4k:      100 kB\n")
	if vals["MemTotal"] != 16384000*1024 || vals["SwapTotal"] != 0 || vals["DirectMap4k"] != 100*1024 {
		t.Fatalf("unexpected meminfo: %v", vals)
	}
}

func TestMountFiltering(t *testing.T) {
	raw := `proc /proc proc rw 0 0
sysfs /sys sysfs rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/mapper/centos-root / xfs rw 0 0
/dev/sda1 /boot ext4 rw 0 0
/dev/mapper/data /data ext4 rw,relatime 0 0
overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0
/dev/sdb1 /mnt/with\040space xfs ro 0 0
`
	entries := filterMountEntries(parseMountEntries(raw))
	if len(entries) != 4 {
		t.Fatalf("want 4 real mounts, got %d: %+v", len(entries), entries)
	}
	if entries[0].Mountpoint != "/" || entries[0].FSType != "xfs" {
		t.Fatalf("root should sort first: %+v", entries[0])
	}
	seenSpace := false
	for _, e := range entries {
		if e.Mountpoint == "/mnt/with space" && e.ReadOnly {
			seenSpace = true
		}
	}
	if !seenSpace {
		t.Fatalf("octal escape or ro flag lost: %+v", entries)
	}
}

func TestParseDiskStats(t *testing.T) {
	raw := `   8       0 sda 100 2 3000 40 200 3 5000 60 0 100 120 0 0 0 0 0
   8       1 sda1 90 2 2800 38 200 3 5000 60 0 100 120 0 0 0 0 0
   7       0 loop0 1 0 1 0 0 0 0 0 0 0 0 0 0 0 0 0
 253       0 dm-0 50 0 1000 20 60 0 2000 30 1 50 60 0 0 0 0 0
`
	stats := parseDiskStats(raw, map[string]bool{"sda": true, "dm-0": true})
	if len(stats) != 2 {
		t.Fatalf("want 2 whole-device stats, got %d", len(stats))
	}
	var sda diskIOStat
	for _, s := range stats {
		if s.Device == "sda" {
			sda = s
		}
	}
	if sda.ReadBytes != 3000*512 || sda.WrittenBytes != 5000*512 || sda.ReadSeconds != 0.04 || sda.WriteSeconds != 0.06 || sda.IOTimeSeconds != 0.1 || sda.InProgress != 0 {
		t.Fatalf("unexpected disk stat: %+v", sda)
	}
}

func TestParseNetDevFiltersVirtualInterfaces(t *testing.T) {
	raw := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  eth0: 2000 20 1 2 0 0 0 0 3000 30 3 4 0 5 0 0
veth12a: 500 5 9 9 0 0 0 0 500 5 9 9 0 0 0 0
docker0: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0
`
	nets := parseNetDev(raw)
	if len(nets) != 2 {
		t.Fatalf("want lo + eth0 only, got %v", nets)
	}
	if _, ok := nets["veth12a"]; ok {
		t.Fatal("veth should be skipped")
	}
	e := nets["eth0"]
	if e.rxBytes != 2000 || e.txBytes != 3000 || e.rxDrops != 2 || e.txDrops != 4 || e.rxErrors != 1 || e.txErrors != 3 {
		t.Fatalf("unexpected eth0 counters: %+v", e)
	}
	names := sortedNetNames(nets)
	if len(names) != 2 || names[0] != "eth0" || names[1] != "lo" {
		t.Fatalf("unexpected deterministic order: %v", names)
	}
}

func TestParseSockstatAndTCPStates(t *testing.T) {
	sock := parseSockstat("sockets: used 120\nTCP: inuse 8 orphan 0 tw 2 alloc 12 mem 3\nUDP: inuse 4 mem 1\n")
	if sock["sockets_used"] != 120 || sock["TCP_inuse"] != 8 || sock["TCP_tw"] != 2 || sock["UDP_inuse"] != 4 {
		t.Fatalf("unexpected sockstat: %v", sock)
	}
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0 0
   1: 0100007F:1F91 0100007F:9999 01 00000000:00000000 00:00000000 00000000     0        0 101 1 0 0
`
	states := parseTCPStates(tcp)
	if states["LISTEN"] != 1 || states["ESTABLISHED"] != 1 {
		t.Fatalf("unexpected tcp states: %v", states)
	}
}
