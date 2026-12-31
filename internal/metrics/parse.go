package metrics

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	metricNameRE = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelNameRE  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

type Sample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// ParsePrometheusText parses the Prometheus text exposition format subset
// emitted by our agent. It deliberately ignores timestamps (the control plane
// assigns receive time to avoid host clock skew) and rejects high-cardinality
// or malformed input.
func ParsePrometheusText(text string) ([]Sample, error) {
	if len(text) > 4*1024*1024 {
		return nil, errors.New("metrics payload exceeds 4 MiB")
	}
	var out []Sample
	lines := 0
	for _, raw := range strings.Split(text, "\n") {
		lines++
		if lines > 20000 {
			return nil, errors.New("too many metric lines")
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		s, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lines, err)
		}
		out = append(out, s)
		if len(out) > 10000 {
			return nil, errors.New("too many samples (limit 10000)")
		}
	}
	return out, nil
}

func parseLine(line string) (Sample, error) {
	var s Sample
	// Split metric{labels} from value by locating the closing brace if present,
	// otherwise the first whitespace.
	var nameAndLabels, rest string
	if i := strings.IndexByte(line, '{'); i >= 0 {
		closeIdx := strings.IndexByte(line[i:], '}')
		if closeIdx < 0 {
			return s, errors.New("unterminated label set")
		}
		closeIdx += i
		nameAndLabels = line[:closeIdx+1]
		rest = strings.TrimSpace(line[closeIdx+1:])
	} else {
		parts := strings.SplitN(line, " ", 2)
		if len(parts) != 2 {
			return s, errors.New("missing value")
		}
		nameAndLabels = parts[0]
		rest = strings.TrimSpace(parts[1])
	}
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return s, errors.New("missing value")
	}
	val, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
		return s, fmt.Errorf("invalid value %q", fields[0])
	}
	s.Value = val
	s.Labels = map[string]string{}
	if i := strings.IndexByte(nameAndLabels, '{'); i >= 0 {
		if !strings.HasSuffix(nameAndLabels, "}") {
			return s, errors.New("malformed label set")
		}
		s.Name = nameAndLabels[:i]
		labelBody := nameAndLabels[i+1 : len(nameAndLabels)-1]
		labels, err := parseLabels(labelBody)
		if err != nil {
			return s, err
		}
		s.Labels = labels
	} else {
		s.Name = nameAndLabels
	}
	if !metricNameRE.MatchString(s.Name) {
		return s, fmt.Errorf("invalid metric name %q", s.Name)
	}
	if len(s.Labels) > 24 {
		return s, errors.New("too many labels")
	}
	return s, nil
}

func parseLabels(body string) (map[string]string, error) {
	out := map[string]string{}
	i := 0
	for i < len(body) {
		for i < len(body) && (body[i] == ',' || body[i] == ' ' || body[i] == '\t') {
			i++
		}
		if i >= len(body) {
			break
		}
		eq := strings.IndexByte(body[i:], '=')
		if eq < 0 {
			return nil, errors.New("malformed label")
		}
		eq += i
		name := strings.TrimSpace(body[i:eq])
		if !labelNameRE.MatchString(name) {
			return nil, fmt.Errorf("invalid label name %q", name)
		}
		i = eq + 1
		for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
			i++
		}
		if i >= len(body) || body[i] != '"' {
			return nil, errors.New("label value must be quoted")
		}
		i++
		var sb strings.Builder
		for i < len(body) && body[i] != '"' {
			if body[i] == '\\' && i+1 < len(body) {
				i++
				switch body[i] {
				case 'n':
					sb.WriteByte('\n')
				case 't':
					sb.WriteByte('\t')
				default:
					sb.WriteByte(body[i])
				}
			} else {
				sb.WriteByte(body[i])
			}
			i++
		}
		if i >= len(body) {
			return nil, errors.New("unterminated label value")
		}
		i++ // closing quote
		out[name] = sb.String()
		for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
			i++
		}
		if i < len(body) && body[i] != ',' {
			return nil, errors.New("expected comma between labels")
		}
	}
	return out, nil
}

// EscapeLabelValue escapes backslash, quote and newline for exposition text.
func EscapeLabelValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}
