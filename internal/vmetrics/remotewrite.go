package vmetrics

import (
	"encoding/binary"
	"errors"
	"math"
	"sort"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

// Prometheus remote write 1.0 wire format (protocol buffer):
//
//	WriteRequest { repeated TimeSeries timeseries = 1; }
//	TimeSeries   { repeated Label labels = 1; repeated Sample samples = 2; }
//	Label        { string name = 1; string value = 2; }
//	Sample       { double value = 1; int64 timestamp = 2; }
//
// The payload is Snappy block-compressed (not framed). The encoder below is
// dependency-free and emits literal-only Snappy blocks, which is valid Snappy
// and compresses trivially at protocol overhead (~3 bytes per 64 KiB). Batches
// are small (one scrape per host), so CPU and bandwidth remain negligible.

const (
	wireVarint  = 0
	wireFixed64 = 1
	wireBytes   = 2
)

func appendUvarint(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func appendTag(dst []byte, field, wire int) []byte {
	return appendUvarint(dst, uint64(field)<<3|uint64(wire))
}

func appendBytesField(dst []byte, field int, b []byte) []byte {
	dst = appendTag(dst, field, wireBytes)
	dst = appendUvarint(dst, uint64(len(b)))
	return append(dst, b...)
}

func appendStringField(dst []byte, field int, s string) []byte {
	dst = appendTag(dst, field, wireBytes)
	dst = appendUvarint(dst, uint64(len(s)))
	return append(dst, s...)
}

type rwLabel struct {
	Name  string
	Value string
}

func encodeLabel(l rwLabel) []byte {
	b := make([]byte, 0, len(l.Name)+len(l.Value)+8)
	b = appendStringField(b, 1, l.Name)
	b = appendStringField(b, 2, l.Value)
	return b
}

func encodeSample(value float64, tsMs int64) []byte {
	b := make([]byte, 0, 24)
	b = append(b, byte(1<<3|wireFixed64))
	var v [8]byte
	binary.LittleEndian.PutUint64(v[:], math.Float64bits(value))
	b = append(b, v[:]...)
	b = appendTag(b, 2, wireVarint)
	b = appendUvarint(b, uint64(tsMs))
	return b
}

func encodeTimeSeries(labels []rwLabel, value float64, tsMs int64) []byte {
	b := make([]byte, 0, 128)
	for _, l := range labels {
		b = appendBytesField(b, 1, encodeLabel(l))
	}
	b = appendBytesField(b, 2, encodeSample(value, tsMs))
	return b
}

// EncodeWriteRequest builds an uncompressed Prometheus remote write 1.0
// WriteRequest. Control-plane labels (host_id, host_name, instance) always
// override any labels supplied by an agent. Samples with non-finite values are
// skipped. Identical label sets are de-duplicated (last value wins).
func EncodeWriteRequest(hostID, hostName string, samples []metrics.Sample, ts time.Time) ([]byte, error) {
	if hostID == "" || hostName == "" {
		return nil, errors.New("host_id and host_name are required")
	}
	tsMs := ts.UnixMilli()
	type series struct {
		labels []rwLabel
		value  float64
		key    string
	}
	seen := make(map[string]int, len(samples))
	all := make([]series, 0, len(samples))
	for _, s := range samples {
		if s.Name == "" {
			continue
		}
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		labelMap := map[string]string{
			"__name__":  s.Name,
			"host_id":   hostID,
			"host_name": hostName,
			"instance":  hostName,
		}
		for k, v := range s.Labels {
			if k == "__name__" || k == "host_id" || k == "host_name" || k == "instance" {
				continue
			}
			labelMap[k] = v
		}
		names := make([]string, 0, len(labelMap))
		for k := range labelMap {
			names = append(names, k)
		}
		sort.Strings(names)
		labels := make([]rwLabel, 0, len(names))
		key := make([]byte, 0, 128)
		for _, n := range names {
			labels = append(labels, rwLabel{Name: n, Value: labelMap[n]})
			key = append(key, n...)
			key = append(key, 0)
			key = append(key, labelMap[n]...)
			key = append(key, 0)
		}
		if i, ok := seen[string(key)]; ok {
			all[i].value = s.Value
			continue
		}
		seen[string(key)] = len(all)
		all = append(all, series{labels: labels, value: s.Value, key: string(key)})
	}
	if len(all) == 0 {
		return nil, errors.New("no valid samples to write")
	}
	out := make([]byte, 0, len(all)*96)
	for _, s := range all {
		out = appendBytesField(out, 1, encodeTimeSeries(s.labels, s.value, tsMs))
	}
	return out, nil
}

// SnappyEncodeLiteral encodes src as a valid Snappy block using only literal
// runs. It needs no external dependency and is deterministic.
func SnappyEncodeLiteral(src []byte) []byte {
	dst := make([]byte, 0, len(src)+len(src)/65536*4+16)
	dst = appendUvarint(dst, uint64(len(src)))
	for len(src) > 0 {
		n := len(src)
		if n > 65536 {
			n = 65536
		}
		l := uint32(n - 1)
		switch {
		case l < 60:
			dst = append(dst, byte(l<<2))
		case l < 1<<8:
			dst = append(dst, 60<<2, byte(l))
		case l < 1<<16:
			dst = append(dst, 61<<2, byte(l), byte(l>>8))
		case l < 1<<24:
			dst = append(dst, 62<<2, byte(l), byte(l>>8), byte(l>>16))
		default:
			dst = append(dst, 63<<2, byte(l), byte(l>>8), byte(l>>16), byte(l>>24))
		}
		dst = append(dst, src[:n]...)
		src = src[n:]
	}
	return dst
}
