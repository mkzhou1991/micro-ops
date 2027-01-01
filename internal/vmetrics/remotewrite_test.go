package vmetrics

import (
	"encoding/binary"
	"math"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

func TestSnappyEncodeLiteralValid(t *testing.T) {
	cases := [][]byte{{}, []byte("hello"), make([]byte, 60), make([]byte, 61), make([]byte, 300), make([]byte, 70000)}
	for _, in := range cases {
		enc := SnappyEncodeLiteral(in)
		got, rest, err := snappyDecodeLiteral(enc)
		if err != nil {
			t.Fatalf("len %d: decode: %v", len(in), err)
		}
		if len(rest) != 0 {
			t.Fatalf("len %d: trailing bytes %d", len(in), len(rest))
		}
		if string(got) != string(in) {
			t.Fatalf("len %d: roundtrip mismatch (got %d bytes)", len(in), len(got))
		}
	}
	if string(SnappyEncodeLiteral([]byte("hello"))) != "\x05\x10hello" {
		t.Fatalf("unexpected literal encoding for hello")
	}
}

// snappyDecodeLiteral is a minimal test-only Snappy block decoder. It handles
// literal runs and copy tags so accidental encoder regressions surface.
func snappyDecodeLiteral(src []byte) ([]byte, []byte, error) {
	uLen, n := binary.Uvarint(src)
	if n <= 0 {
		return nil, nil, errBadVarint
	}
	src = src[n:]
	out := make([]byte, 0, uLen)
	for len(out) < int(uLen) {
		if len(src) == 0 {
			return nil, nil, errBadVarint
		}
		tag := src[0]
		switch tag & 3 {
		case 0:
			h := int(tag >> 2)
			l := h + 1
			if h >= 60 {
				nb := h - 59
				if len(src) < 1+nb {
					return nil, nil, errBadVarint
				}
				l = 0
				for i := 0; i < nb; i++ {
					l |= int(src[1+i]) << (8 * i)
				}
				l++
				src = src[1+nb:]
			} else {
				src = src[1:]
			}
			if len(src) < l {
				return nil, nil, errBadVarint
			}
			out = append(out, src[:l]...)
			src = src[l:]
		case 1:
			if len(src) < 2 {
				return nil, nil, errBadVarint
			}
			l := 4 + int(tag>>2&7)
			off := int(tag>>5)<<8 | int(src[1])
			src = src[2:]
			if off <= 0 || off > len(out) {
				return nil, nil, errBadVarint
			}
			for i := 0; i < l; i++ {
				out = append(out, out[len(out)-off])
			}
		case 2:
			if len(src) < 2 {
				return nil, nil, errBadVarint
			}
			l := int(tag>>2) + 1
			off := int(src[1]) | int(src[2])<<8
			src = src[3:]
			if off <= 0 || off > len(out) {
				return nil, nil, errBadVarint
			}
			for i := 0; i < l; i++ {
				out = append(out, out[len(out)-off])
			}
		case 3:
			if len(src) < 5 {
				return nil, nil, errBadVarint
			}
			l := int(tag>>2) + 1
			off := int(binary.LittleEndian.Uint32(src[1:5]))
			src = src[5:]
			if off <= 0 || off > len(out) {
				return nil, nil, errBadVarint
			}
			for i := 0; i < l; i++ {
				out = append(out, out[len(out)-off])
			}
		}
	}
	if len(out) != int(uLen) {
		return nil, nil, errBadVarint
	}
	return out, src, nil
}

var errBadVarint = &testErr{"malformed snappy block"}

type testErr struct{ s string }

func (e *testErr) Error() string { return e.s }

// pbFields decodes protobuf length-delimited/varint/fixed64 fields without
// generating code; used to assert the remote-write wire shape.
func pbFields(t *testing.T, b []byte) map[int][][]byte {
	t.Helper()
	out := map[int][][]byte{}
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			t.Fatalf("bad tag varint")
		}
		b = b[n:]
		field := int(tag >> 3)
		switch tag & 7 {
		case 0:
			_, n := binary.Uvarint(b)
			if n <= 0 {
				t.Fatalf("bad varint field %d", field)
			}
			out[field] = append(out[field], append([]byte(nil), b[:n]...))
			b = b[n:]
		case 1:
			if len(b) < 8 {
				t.Fatalf("short fixed64 field %d", field)
			}
			out[field] = append(out[field], append([]byte(nil), b[:8]...))
			b = b[8:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || uint64(len(b)-n) < l {
				t.Fatalf("bad bytes field %d", field)
			}
			b = b[n:]
			out[field] = append(out[field], append([]byte(nil), b[:l]...))
			b = b[l:]
		default:
			t.Fatalf("unexpected wire type %d", tag&7)
		}
	}
	return out
}

func TestEncodeWriteRequestWireShape(t *testing.T) {
	ts := time.UnixMilli(1767225600123)
	raw, err := EncodeWriteRequest("h_1", "host-1", []metrics.Sample{
		{Name: "node_load1", Value: 1.25},
		{Name: "node_memory_MemTotal_bytes", Labels: map[string]string{"host_id": "evil", "instance": "evil"}, Value: 1024},
		{Name: "nan_metric", Value: math.NaN()},
		{Name: "node_load1", Value: 2.5}, // duplicate series: last wins
	}, ts)
	if err != nil {
		t.Fatal(err)
	}
	req := pbFields(t, raw)
	if len(req[1]) != 2 {
		t.Fatalf("want 2 unique time series, got %d", len(req[1]))
	}
	for i, tsRaw := range req[1] {
		series := pbFields(t, tsRaw)
		if len(series[1]) == 0 {
			t.Fatalf("series %d has no labels", i)
		}
		labels := map[string]string{}
		prev := ""
		for _, lr := range series[1] {
			lf := pbFields(t, lr)
			name, value := string(lf[1][0]), string(lf[2][0])
			if prev >= name {
				t.Fatalf("labels not strictly sorted: %q after %q", name, prev)
			}
			prev = name
			labels[name] = value
		}
		if labels["host_id"] != "h_1" || labels["host_name"] != "host-1" || labels["instance"] != "host-1" {
			t.Fatalf("control-plane labels not enforced: %v", labels)
		}
		samples := pbFields(t, series[2][0])
		if len(samples[1]) != 1 || len(samples[2]) != 1 {
			t.Fatalf("sample fields missing")
		}
		gotTs, _ := binary.Uvarint(samples[2][0])
		if got := int64(gotTs); got != ts.UnixMilli() {
			t.Fatalf("timestamp = %d", got)
		}
		if labels["__name__"] == "node_load1" {
			if got := math.Float64frombits(binary.LittleEndian.Uint64(samples[1][0])); got != 2.5 {
				t.Fatalf("duplicate series should retain last value, got %v", got)
			}
		}
	}
}

func TestEncodeWriteRequestRejectsEmpty(t *testing.T) {
	if _, err := EncodeWriteRequest("", "h", []metrics.Sample{{Name: "x", Value: 1}}, time.Now()); err == nil {
		t.Fatal("expected error for empty host id")
	}
	if _, err := EncodeWriteRequest("h", "h", []metrics.Sample{{Name: "x", Value: math.Inf(1)}}, time.Now()); err == nil {
		t.Fatal("expected error when no finite samples remain")
	}
}
