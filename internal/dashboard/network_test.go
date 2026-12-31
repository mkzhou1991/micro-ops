package dashboard

import (
	"math"
	"testing"
	"time"
)

func TestParseNICMetrics(t *testing.T) {
	raw := []byte(`[
		{"name":"micromgr_network_receive_bytes_per_second","labels":{"nic":"eth0"},"value":1000},
		{"name":"micromgr_network_transmit_bytes_per_second","labels":{"nic":"eth0"},"value":2000},
		{"name":"micromgr_network_receive_packets_per_second","labels":{"nic":"eth0"},"value":10},
		{"name":"micromgr_network_transmit_packets_per_second","labels":{"nic":"eth0"},"value":20},
		{"name":"micromgr_network_receive_errors_per_second","labels":{"nic":"eth0"},"value":1},
		{"name":"micromgr_network_transmit_errors_per_second","labels":{"nic":"eth0"},"value":2},
		{"name":"micromgr_network_receive_drops_per_second","labels":{"nic":"eth0"},"value":3},
		{"name":"micromgr_network_transmit_drops_per_second","labels":{"nic":"eth0"},"value":4},
		{"name":"micromgr_network_receive_bytes_per_second","labels":{"nic":"eth1"},"value":1500.5},
		{"name":"micromgr_network_transmit_drops_per_second","labels":{"nic":"eth1"},"value":7},
		{"name":"micromgr_network_receive_errors_per_second","labels":{"device":"ens3"},"value":9},
		{"name":"micromgr_cpu_usage_percent","labels":{},"value":55},
		{"name":"micromgr_tcp_connections","labels":{"state":"ESTABLISHED"},"value":9},
		{"name":"micromgr_network_transmit_bytes_per_second","labels":{},"value":99},
		{"name":"micromgr_network_receive_bytes_per_second","labels":{"nic":"eth0"},"value":0}
	]`)
	got := parseNICMetrics(raw)
	if len(got) != 3 {
		t.Fatalf("parseNICMetrics returned %d NICs (%v), want 3", len(got), got)
	}
	byNIC := map[string]nicValues{}
	for _, v := range got {
		byNIC[v.nic] = v
	}
	wantEth0 := nicValues{
		nic: "eth0", rxBps: 0, txBps: 2000, rxPps: 10, txPps: 20,
		rxErrors: 1, txErrors: 2, rxDrops: 3, txDrops: 4,
	}
	if byNIC["eth0"] != wantEth0 {
		t.Fatalf("eth0 = %+v, want %+v (duplicate sample must overwrite, other fields stay mapped)", byNIC["eth0"], wantEth0)
	}
	wantEth1 := nicValues{nic: "eth1", rxBps: 1500.5, txDrops: 7}
	if byNIC["eth1"] != wantEth1 {
		t.Fatalf("eth1 = %+v, want %+v", byNIC["eth1"], wantEth1)
	}
	wantEns3 := nicValues{nic: "ens3", rxErrors: 9}
	if byNIC["ens3"] != wantEns3 {
		t.Fatalf("ens3 (device fallback) = %+v, want %+v", byNIC["ens3"], wantEns3)
	}
}

func TestParseNICMetricsInvalidInput(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte(""), []byte("null"), []byte("{}"), []byte("not json"), []byte("[]")} {
		if got := parseNICMetrics(raw); len(got) != 0 {
			t.Fatalf("parseNICMetrics(%q) = %v, want empty", string(raw), got)
		}
	}
}

func TestBuildInterfaceItemsSortAndLimit(t *testing.T) {
	tsA := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tsB := tsA.Add(15 * time.Second)
	rawA := []byte(`[
		{"name":"micromgr_network_receive_bytes_per_second","labels":{"nic":"eth1"},"value":11},
		{"name":"micromgr_network_transmit_bytes_per_second","labels":{"nic":"eth1"},"value":12},
		{"name":"micromgr_network_receive_bytes_per_second","labels":{"nic":"eth0"},"value":21},
		{"name":"micromgr_network_transmit_bytes_per_second","labels":{"nic":"eth0"},"value":22}
	]`)
	rawB := []byte(`[
		{"name":"micromgr_network_receive_bytes_per_second","labels":{"nic":"eth0"},"value":31}
	]`)
	rows := []interfaceHostRow{
		{HostID: "h_b", HostName: "web-b", SampledAt: &tsB, Raw: rawB},
		{HostID: "h_a", HostName: "web-a", SampledAt: &tsA, Raw: rawA},
		{HostID: "h_bad", HostName: "web-c", SampledAt: nil, Raw: []byte("broken")},
	}
	items := buildInterfaceItems(rows, 0)
	if len(items) != 3 {
		t.Fatalf("items len = %d, want 3 (invalid raw yields nothing)", len(items))
	}
	type key struct{ host, nic string }
	want := []key{{"web-a", "eth0"}, {"web-a", "eth1"}, {"web-b", "eth0"}}
	for i, w := range want {
		if items[i].HostName != w.host || items[i].NIC != w.nic {
			t.Fatalf("items[%d] = %s/%s, want %s/%s", i, items[i].HostName, items[i].NIC, w.host, w.nic)
		}
	}
	if items[0].HostID != "h_a" || items[0].RxBps != 21 || items[0].TxBps != 22 {
		t.Fatalf("web-a/eth0 item = %+v", items[0])
	}
	if items[1].RxBps != 11 || items[1].TxBps != 12 {
		t.Fatalf("web-a/eth1 item = %+v", items[1])
	}
	if items[2].HostID != "h_b" || items[2].RxBps != 31 || items[2].SampledAt == nil || !items[2].SampledAt.Equal(tsB) {
		t.Fatalf("web-b/eth0 item = %+v", items[2])
	}
	if items[0].SampledAt == nil || !items[0].SampledAt.Equal(tsA) {
		t.Fatalf("web-a/eth0 sampled_at = %v", items[0].SampledAt)
	}

	limited := buildInterfaceItems(rows, 2)
	if len(limited) != 2 || limited[0].NIC != "eth0" || limited[1].NIC != "eth1" {
		t.Fatalf("limited items = %+v", limited)
	}
	if empty := buildInterfaceItems(nil, maxInterfaceItems); empty == nil || len(empty) != 0 {
		t.Fatalf("empty rows should return a non-nil empty slice, got %#v", empty)
	}
}

func TestParseUplinkMbps(t *testing.T) {
	cases := []struct {
		raw    string
		want   float64
		wantOK bool
	}{
		{`120`, 120, true},
		{`{"value":200}`, 200, true},
		{`{"mbps":300.5}`, 300.5, true},
		{`{"uplink_mbps":" 1000 "}`, 1000, true},
		{`"250"`, 250, true},
		{`{"value":0}`, 0, false},
		{`{"value":-5}`, 0, false},
		{`{"value":"abc"}`, 0, false},
		{`{}`, 0, false},
		{`[]`, 0, false},
		{`not-json`, 0, false},
		{``, 0, false},
	}
	for _, tc := range cases {
		got, ok := parseUplinkMbps([]byte(tc.raw))
		if ok != tc.wantOK || (ok && math.Abs(got-tc.want) > 1e-9) {
			t.Fatalf("parseUplinkMbps(%s) = %v, %v; want %v, %v", tc.raw, got, ok, tc.want, tc.wantOK)
		}
	}
}

func TestTrafficDefsCoverRequiredSeries(t *testing.T) {
	wantNames := []string{"rx_bps", "tx_bps", "rx_pps", "tx_pps", "rx_errors", "tx_errors", "rx_drops", "tx_drops", "tcp_connections"}
	if len(trafficDefs) != len(wantNames) {
		t.Fatalf("trafficDefs len = %d, want %d", len(trafficDefs), len(wantNames))
	}
	for i, want := range wantNames {
		if trafficDefs[i].Name != want {
			t.Fatalf("trafficDefs[%d].Name = %q, want %q", i, trafficDefs[i].Name, want)
		}
		if trafficDefs[i].Metric == "" || trafficDefs[i].Title == "" {
			t.Fatalf("trafficDefs[%d] incomplete: %+v", i, trafficDefs[i])
		}
	}
}
