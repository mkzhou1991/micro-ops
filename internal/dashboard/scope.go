package dashboard

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	stepGranularity = 15 * time.Second
	maxSeriesPoints = 1500
)

var (
	errHostIDInvalid  = errors.New("host id contains characters outside [A-Za-z0-9_-]")
	errNoVisibleHosts = errors.New("no visible hosts in scope")
	errUnknownMetric  = errors.New("unknown metric key")

	hostIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

func validHostID(id string) bool {
	return hostIDRE.MatchString(id)
}

// hostScope describes which hosts a request may observe. It is always derived
// from the authenticated principal's scope_groups on the server side and can
// never be widened by query parameters.
type hostScope struct {
	global      bool
	scopeGroups []string
	group       string
	env         string
}

func newHostScope(p *auth.Principal, group, env string) hostScope {
	sc := hostScope{group: group, env: env, global: p == nil || p.HasGlobalScope()}
	if !sc.global {
		sc.scopeGroups = scopeGroupList(p)
	}
	return sc
}

// scopeGroupList returns the principal's configured group IDs in a stable
// order. A non-global principal with no configured groups yields an empty
// list, which matches no host at all.
func scopeGroupList(p *auth.Principal) []string {
	out := make([]string, 0)
	if p == nil || p.HasGlobalScope() {
		return out
	}
	for gid := range p.ScopeGroups {
		out = append(out, gid)
	}
	sort.Strings(out)
	return out
}

func (sc hostScope) hasQueryFilter() bool {
	return sc.group != "" || sc.env != ""
}

type argList struct {
	args []any
}

func (a *argList) add(v any) string {
	a.args = append(a.args, v)
	return "$" + strconv.Itoa(len(a.args))
}

// hostWhere builds SQL predicates for alias using the scope_groups restriction
// and the optional group/env filters. Every predicate is applied in SQL before
// aggregation so out-of-scope hosts never contribute to any count.
func (sc hostScope) hostWhere(alias string, a *argList) []string {
	var out []string
	if !sc.global {
		groups := sc.scopeGroups
		if groups == nil {
			groups = []string{}
		}
		out = append(out, fmt.Sprintf("%s.group_id = ANY(%s)", alias, a.add(groups)))
	}
	if sc.group != "" {
		out = append(out, fmt.Sprintf("%s.group_id = %s", alias, a.add(sc.group)))
	}
	if sc.env != "" {
		out = append(out, fmt.Sprintf("%s.env = %s", alias, a.add(sc.env)))
	}
	return out
}

// groupWhere builds SQL predicates for a config.host_groups alias. Non-global
// principals only see groups inside their scope (including zero-host groups),
// and group/env filters additionally narrow the group list.
func (sc hostScope) groupWhere(alias string, a *argList) []string {
	var out []string
	if !sc.global {
		groups := sc.scopeGroups
		if groups == nil {
			groups = []string{}
		}
		out = append(out, fmt.Sprintf("%s.id = ANY(%s)", alias, a.add(groups)))
	}
	if sc.group != "" {
		out = append(out, fmt.Sprintf("%s.id = %s", alias, a.add(sc.group)))
	}
	if sc.env != "" {
		out = append(out, fmt.Sprintf("%s.env = %s", alias, a.add(sc.env)))
	}
	return out
}

// alertPredicate selects active alerts whose host is visible. Alerts without a
// host (global probe/certificate alerts) are counted only when no group/env
// filter is active, mirroring the documented summary rules.
func (sc hostScope) alertPredicate(a *argList) string {
	hostConds := sc.hostWhere("h", a)
	hostBound := "a.host_id IS NOT NULL"
	if len(hostConds) > 0 {
		hostBound += " AND " + strings.Join(hostConds, " AND ")
	}
	parts := []string{"(" + hostBound + ")"}
	if !sc.hasQueryFilter() {
		parts = append(parts, "a.host_id IS NULL")
	}
	return "(" + strings.Join(parts, " OR ") + ")"
}

// jobVisibility returns the SQL predicate restricting jobs.jobs rows. Jobs do
// not carry a host scope column, so a non-global principal may count jobs they
// requested themselves or jobs whose every target host is inside the visible
// scope/filter. A global principal sees all jobs unless group/env filters are
// given, in which case only jobs whose targets all match the filters count.
func (sc hostScope) jobVisibility(jobAlias string, a *argList, selfIDs []string) string {
	if sc.global && !sc.hasQueryFilter() {
		return ""
	}
	hostConds := sc.hostWhere("h", a)
	hostPred := ""
	inside := "TRUE"
	if len(hostConds) > 0 {
		hostPred = " AND " + strings.Join(hostConds, " AND ")
		inside = strings.Join(hostConds, " AND ")
	}
	inScope := fmt.Sprintf("(EXISTS (SELECT 1 FROM jobs.job_targets jt JOIN config.hosts h ON h.id = jt.host_id WHERE jt.job_id = %s.id%s) AND NOT EXISTS (SELECT 1 FROM jobs.job_targets jt JOIN config.hosts h ON h.id = jt.host_id WHERE jt.job_id = %s.id AND NOT (%s)))",
		jobAlias, hostPred, jobAlias, inside)
	if !sc.global && len(selfIDs) > 0 {
		return fmt.Sprintf("(%s OR %s.requested_by = ANY(%s))", inScope, jobAlias, a.add(selfIDs))
	}
	return inScope
}

// auditPredicate keeps global (host_id = ”) audit events plus host-bound
// events for hosts inside the visible set.
func (sc hostScope) auditPredicate(alias string, a *argList) string {
	hostConds := sc.hostWhere("h", a)
	if len(hostConds) == 0 {
		return "TRUE"
	}
	return fmt.Sprintf("(%s.host_id = '' OR EXISTS (SELECT 1 FROM config.hosts h WHERE h.id = %s.host_id AND %s))",
		alias, alias, strings.Join(hostConds, " AND "))
}

// hostFilter carries the visible host IDs used to restrict cluster-wide
// VictoriaMetrics queries. scoped=false means the principal has global scope.
type hostFilter struct {
	scoped bool
	ids    []string
}

// metricQuery builds sum(<metric>) or sum(<metric>{host_id=~"a|b"}). A scoped
// filter with zero visible hosts is rejected so callers never fall back to an
// unfiltered cluster query. IDs outside [A-Za-z0-9_-] are rejected to prevent
// PromQL injection.
func (f hostFilter) metricQuery(metric string) (string, error) {
	if !f.scoped {
		return "sum(" + metric + ")", nil
	}
	if len(f.ids) == 0 {
		return "", errNoVisibleHosts
	}
	seen := make(map[string]struct{}, len(f.ids))
	clean := make([]string, 0, len(f.ids))
	for _, id := range f.ids {
		if !validHostID(id) {
			return "", fmt.Errorf("%w: %q", errHostIDInvalid, id)
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return "", errNoVisibleHosts
	}
	sort.Strings(clean)
	return fmt.Sprintf("sum(%s{host_id=~%q})", metric, strings.Join(clean, "|")), nil
}

var (
	summaryRanges = map[string]time.Duration{
		"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
	}
	seriesRanges = map[string]time.Duration{
		"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour,
		"30d": 30 * 24 * time.Hour, "90d": 90 * 24 * time.Hour, "180d": 180 * 24 * time.Hour, "365d": 365 * 24 * time.Hour,
	}
)

func parseRange(raw string, allowed map[string]time.Duration) (string, time.Duration, bool) {
	key := strings.TrimSpace(raw)
	if key == "" {
		key = "1h"
	}
	d, ok := allowed[key]
	if !ok {
		return key, 0, false
	}
	return key, d, true
}

// computeStep chooses max(15s, range/600) rounded up to a 15s multiple and
// guarantees no more than maxSeriesPoints (1500) samples in the window.
func computeStep(d time.Duration) time.Duration {
	secs := int64(d / time.Second)
	if secs <= 0 {
		secs = int64(time.Hour / time.Second)
	}
	need := (secs + 599) / 600
	if need < 1 {
		need = 1
	}
	const gran = int64(stepGranularity / time.Second)
	steps := ((need + gran - 1) / gran) * gran
	if steps < gran {
		steps = gran
	}
	for secs/steps+1 > maxSeriesPoints {
		steps += gran
	}
	return time.Duration(steps) * time.Second
}

func rangeWindow(now time.Time, d time.Duration) (from, to time.Time) {
	to = now.UTC().Truncate(time.Second)
	from = to.Add(-d)
	return from, to
}
