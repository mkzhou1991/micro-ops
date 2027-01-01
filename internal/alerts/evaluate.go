package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

type finding struct {
	key        string
	hostID     *string
	summary    string
	value      *float64
	threshold  *float64
	labelsJSON json.RawMessage
}

func hostKey(hostID *string) string {
	if hostID == nil {
		return ""
	}
	return *hostID
}

func makeLabels(labels map[string]any) json.RawMessage {
	if len(labels) == 0 {
		return json.RawMessage(`{}`)
	}
	b, err := json.Marshal(labels)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(b)
}

func (e *Engine) evalLoop(ctx context.Context) {
	if e.s == nil || e.s.Store == nil {
		return
	}
	e.runEvalTick(ctx)
	interval := e.tick
	if interval <= 0 {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.runEvalTick(ctx)
		}
	}
}

func (e *Engine) runEvalTick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	tickCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := e.evalOnce(tickCtx); err != nil && ctx.Err() == nil {
		e.log.Error("alert evaluation tick failed", "error", err)
	}
}

func (e *Engine) evalOnce(ctx context.Context) error {
	now := time.Now().UTC()
	hosts, err := e.loadHostSnapshots(ctx)
	if err != nil {
		return fmt.Errorf("load host snapshots: %w", err)
	}
	hostsByID := make(map[string]HostSnapshot, len(hosts))
	for _, h := range hosts {
		hostsByID[h.ID] = h
	}
	rules, err := e.loadEnabledRules(ctx)
	if err != nil {
		return fmt.Errorf("load enabled rules: %w", err)
	}
	if len(rules) == 0 {
		return nil
	}
	silences, err := e.loadActiveSilences(ctx, now)
	if err != nil {
		return fmt.Errorf("load active silences: %w", err)
	}
	channels, err := e.loadEnabledChannelIDs(ctx)
	if err != nil {
		return fmt.Errorf("load enabled channels: %w", err)
	}
	for i := range rules {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := e.evalRule(ctx, rules[i], hosts, hostsByID, silences, channels, now); err != nil {
			e.log.Error("evaluate alert rule failed", "rule_id", rules[i].ID, "error", err)
		}
	}
	return nil
}

func (e *Engine) loadHostSnapshots(ctx context.Context) ([]HostSnapshot, error) {
	rows, err := e.s.Store.Pool.Query(ctx, `
		SELECT h.id, h.name, h.group_id, h.env, h.status, h.last_seen_at, h.maintenance_until,
			m.cpu_percent, m.memory_percent, m.disk_percent, m.load1, COALESCE(m.raw, '[]'::jsonb)
		FROM config.hosts h
		LEFT JOIN config.host_metrics_latest m ON m.host_id = h.id
		WHERE h.status IN ('online', 'offline')
		ORDER BY h.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostSnapshot
	for rows.Next() {
		var h HostSnapshot
		var raw []byte
		if err := rows.Scan(&h.ID, &h.Name, &h.GroupID, &h.Env, &h.Status, &h.LastSeenAt,
			&h.MaintenanceUntil, &h.CPUPercent, &h.MemoryPercent, &h.DiskPercent, &h.Load1, &raw); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &h.Raw)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (e *Engine) loadEnabledRules(ctx context.Context) ([]Rule, error) {
	rows, err := e.s.Store.Pool.Query(ctx,
		`SELECT `+ruleColumns+` FROM config.alert_rules WHERE enabled = true ORDER BY id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		rule, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (e *Engine) loadActiveSilences(ctx context.Context, now time.Time) ([]Silence, error) {
	rows, err := e.s.Store.Pool.Query(ctx, `SELECT target_type, target_id FROM config.silences
		WHERE enabled = true AND starts_at <= $1 AND ends_at > $1`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Silence
	for rows.Next() {
		var s Silence
		if err := rows.Scan(&s.TargetType, &s.TargetID); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (e *Engine) loadEnabledChannelIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := e.s.Store.Pool.Query(ctx, `SELECT id FROM config.notification_channels WHERE enabled = true`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (e *Engine) evalRule(ctx context.Context, rule Rule, hosts []HostSnapshot, hostsByID map[string]HostSnapshot, silences []Silence, channels map[string]bool, now time.Time) error {
	return e.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		active, err := loadActiveInstancesForRule(ctx, tx, rule.ID)
		if err != nil {
			return err
		}
		var (
			findings    map[string]finding
			skipMissing func(AlertInstance) bool
		)
		switch rule.Type {
		case ruleTypeMetric:
			findings, skipMissing, err = buildMetricFindings(rule, hosts, hostsByID)
		case ruleTypeOffline:
			findings = buildOfflineFindings(rule, hosts)
		case ruleTypeProbe:
			findings, err = buildProbeFindings(ctx, tx, rule)
		case ruleTypeCert:
			findings, err = buildCertFindings(ctx, tx, rule, now)
		default:
			return nil
		}
		if err != nil {
			return err
		}
		return e.applyRuleFindings(ctx, tx, rule, active, findings, skipMissing, hostsByID, silences, channels, now)
	})
}

func loadActiveInstancesForRule(ctx context.Context, tx pgx.Tx, ruleID string) ([]AlertInstance, error) {
	rows, err := tx.Query(ctx, `SELECT id, rule_id, host_id, status, severity, summary, labels_json,
			value, threshold, started_at, last_seen_at, last_notified_at,
			acked_by, acked_at, resolved_at, silence_until
		FROM config.alert_instances
		WHERE rule_id = $1 AND status IN ('pending','firing','acked')
		ORDER BY id ASC
		FOR UPDATE`, ruleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertInstance
	for rows.Next() {
		var a AlertInstance
		if err := rows.Scan(&a.ID, &a.RuleID, &a.HostID, &a.Status, &a.Severity, &a.Summary, &a.LabelsJSON,
			&a.Value, &a.Threshold, &a.StartedAt, &a.LastSeenAt, &a.LastNotifiedAt,
			&a.AckedBy, &a.AckedAt, &a.ResolvedAt, &a.SilenceUntil); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func buildMetricFindings(rule Rule, hosts []HostSnapshot, hostsByID map[string]HostSnapshot) (map[string]finding, func(AlertInstance) bool, error) {
	cond := parseRuleCondition(rule.Type, rule.ConditionJSON)
	def, okDef := alertMetricDef(cond.Metric)
	if !okDef || !validOperators[cond.Operator] {
		return nil, nil, errors.New("invalid metric condition")
	}
	target := parseRuleTarget(rule.TargetJSON)
	findings := map[string]finding{}
	for i := range hosts {
		h := hosts[i]
		if !target.matches(h) {
			continue
		}
		v, ok := h.metricFor(def.Key, cond.Operator)
		if !ok {
			continue
		}
		if !cond.Matches(v) {
			continue
		}
		id := h.ID
		val := v
		threshold := cond.Threshold
		findings[h.ID] = finding{
			key: h.ID, hostID: &id,
			summary: fmt.Sprintf("%s · %s", rule.Name, h.Name),
			value:   &val, threshold: &threshold,
			labelsJSON: makeLabels(map[string]any{
				"metric": def.Key, "operator": cond.Operator, "threshold": cond.Threshold,
			}),
		}
	}
	skip := func(inst AlertInstance) bool {
		if inst.HostID == nil {
			return false
		}
		h, ok := hostsByID[*inst.HostID]
		if !ok {
			return false
		}
		if !target.matches(h) {
			return false
		}
		hasMetric := h.hasMetric(def.Key)
		return !hasMetric
	}
	return findings, skip, nil
}

func buildOfflineFindings(rule Rule, hosts []HostSnapshot) map[string]finding {
	target := parseRuleTarget(rule.TargetJSON)
	findings := map[string]finding{}
	for i := range hosts {
		h := hosts[i]
		if !target.matches(h) {
			continue
		}
		if h.Status != "offline" || h.LastSeenAt == nil {
			continue
		}
		id := h.ID
		findings[h.ID] = finding{
			key: h.ID, hostID: &id,
			summary:    "主机离线 · " + h.Name,
			labelsJSON: makeLabels(map[string]any{"status": "offline", "host_name": h.Name}),
		}
	}
	return findings
}

func buildProbeFindings(ctx context.Context, tx pgx.Tx, rule Rule) (map[string]finding, error) {
	threshold := parseProbeThreshold(rule.ConditionJSON)
	rows, err := tx.Query(ctx, `
		SELECT p.id, p.name, r.success
		FROM config.probes p
		JOIN LATERAL (
			SELECT success, checked_at, id FROM config.probe_results
			WHERE probe_id = p.id
			ORDER BY checked_at DESC, id DESC
			LIMIT $1
		) r ON true
		WHERE p.enabled = true
		ORDER BY p.id ASC, r.checked_at DESC, r.id DESC`, threshold)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type probeResults struct {
		name    string
		results []bool
	}
	byProbe := map[string]*probeResults{}
	var order []string
	for rows.Next() {
		var probeID, name string
		var success bool
		if err := rows.Scan(&probeID, &name, &success); err != nil {
			return nil, err
		}
		pr, ok := byProbe[probeID]
		if !ok {
			pr = &probeResults{name: name}
			byProbe[probeID] = pr
			order = append(order, probeID)
		}
		pr.results = append(pr.results, success)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	type failingProbe struct {
		id, name string
		fails    int
	}
	var failing []failingProbe
	for _, id := range order {
		pr := byProbe[id]
		fails := ConsecutiveFailures(pr.results)
		if fails >= threshold {
			failing = append(failing, failingProbe{id: id, name: pr.name, fails: fails})
		}
	}
	if len(failing) == 0 {
		return map[string]finding{}, nil
	}
	sort.Slice(failing, func(i, j int) bool {
		if failing[i].fails != failing[j].fails {
			return failing[i].fails > failing[j].fails
		}
		if failing[i].name != failing[j].name {
			return failing[i].name < failing[j].name
		}
		return failing[i].id < failing[j].id
	})
	primary := failing[0]
	val := float64(primary.fails)
	th := float64(threshold)
	labels := map[string]any{
		"probe_id": primary.id, "probe_name": primary.name, "consecutive_failures": primary.fails,
	}
	if len(failing) > 1 {
		ids := make([]string, 0, len(failing))
		names := make([]string, 0, len(failing))
		for _, f := range failing {
			ids = append(ids, f.id)
			names = append(names, f.name)
		}
		labels["failing_probe_ids"] = ids
		labels["failing_probe_names"] = names
	}
	return map[string]finding{
		"": {
			key: "", hostID: nil, summary: "探针连续失败 · " + primary.name,
			value: &val, threshold: &th, labelsJSON: makeLabels(labels),
		},
	}, nil
}

func buildCertFindings(ctx context.Context, tx pgx.Tx, rule Rule, now time.Time) (map[string]finding, error) {
	days := parseCertDays(rule.ConditionJSON)
	deadline := now.Add(time.Duration(days) * 24 * time.Hour)
	rows, err := tx.Query(ctx, `
		SELECT id, probe_id, host_id, domain, port, not_after
		FROM config.certificates
		WHERE not_after IS NOT NULL AND not_after > $1 AND not_after <= $2
		ORDER BY not_after ASC, domain ASC, id ASC`, now, deadline)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	findings := map[string]finding{}
	for rows.Next() {
		var certID, probeID, domain string
		var hostID *string
		var port int
		var notAfter time.Time
		if err := rows.Scan(&certID, &probeID, &hostID, &domain, &port, &notAfter); err != nil {
			return nil, err
		}
		key := hostKey(hostID)
		if _, exists := findings[key]; exists {
			continue // first row per host key has the earliest expiry
		}
		var hostCopy *string
		if hostID != nil {
			v := *hostID
			hostCopy = &v
		}
		val := notAfter.Sub(now).Hours() / 24
		th := float64(days)
		findings[key] = finding{
			key: key, hostID: hostCopy,
			summary: "证书即将到期 · " + domain,
			value:   &val, threshold: &th,
			labelsJSON: makeLabels(map[string]any{
				"certificate_id": certID, "probe_id": probeID, "domain": domain,
				"port": port, "not_after": notAfter.UTC().Format(time.RFC3339),
			}),
		}
	}
	return findings, rows.Err()
}

func (e *Engine) applyRuleFindings(ctx context.Context, tx pgx.Tx, rule Rule, active []AlertInstance, findings map[string]finding, skipMissing func(AlertInstance) bool, hostsByID map[string]HostSnapshot, silences []Silence, channels map[string]bool, now time.Time) error {
	activeByKey := make(map[string]*AlertInstance, len(active))
	for i := range active {
		activeByKey[hostKey(active[i].HostID)] = &active[i]
	}
	// Process existing active instances.
	for i := range active {
		inst := &active[i]
		key := hostKey(inst.HostID)
		f, abnormal := findings[key]
		if !abnormal && skipMissing != nil && skipMissing(*inst) {
			// Metric data missing: keep the current state rather than resolving.
			continue
		}
		_, tr := DecideTransition(inst.Status, inst.StartedAt, abnormal, rule.ForSeconds, now)
		switch tr {
		case TransitionRenew:
			if err := updateActiveInstance(ctx, tx, inst.ID, f, rule.Severity, now); err != nil {
				return err
			}
			applyFinding(inst, f, rule.Severity, now)
		case TransitionPendingToFiring:
			if err := updateInstanceToFiring(ctx, tx, inst.ID, f, rule.Severity, now); err != nil {
				return err
			}
			applyFinding(inst, f, rule.Severity, now)
			inst.Status = statusFiring
			if err := insertSystemAlertEvent(ctx, tx, inst.ID, "firing", inst.Summary, now); err != nil {
				return err
			}
			enqueued, err := e.emitNotification(ctx, tx, rule, inst, hostFor(hostsByID, inst.HostID), silences, channels, now, eventAlertFired, "fired")
			if err != nil {
				return err
			}
			if enqueued > 0 {
				if err := markNotified(ctx, tx, inst.ID, now); err != nil {
					return err
				}
				inst.LastNotifiedAt = &now
			}
		case TransitionResolve:
			wasNotifying := inst.Status == statusFiring || inst.Status == statusAcked
			if _, err := tx.Exec(ctx,
				`UPDATE config.alert_instances SET status='resolved', resolved_at=$2, last_seen_at=$2 WHERE id=$1`,
				inst.ID, now); err != nil {
				return err
			}
			inst.Status = statusResolved
			inst.ResolvedAt = &now
			inst.LastSeenAt = now
			if err := insertSystemAlertEvent(ctx, tx, inst.ID, "resolved", "告警已恢复："+inst.Summary, now); err != nil {
				return err
			}
			if wasNotifying {
				enqueued, err := e.emitNotification(ctx, tx, rule, inst, hostFor(hostsByID, inst.HostID), silences, channels, now, eventAlertResolved, "resolved")
				if err != nil {
					return err
				}
				if enqueued > 0 {
					if err := markNotified(ctx, tx, inst.ID, now); err != nil {
						return err
					}
					inst.LastNotifiedAt = &now
				}
			}
		case TransitionNone:
			// nothing to do
		}
	}

	// Create new instances for abnormal findings without an active instance.
	newKeys := make([]string, 0)
	for key := range findings {
		if _, exists := activeByKey[key]; !exists {
			newKeys = append(newKeys, key)
		}
	}
	sort.Strings(newKeys)
	for _, key := range newKeys {
		f := findings[key]
		newStatus, tr := DecideTransition("", now, true, rule.ForSeconds, now)
		inst := AlertInstance{
			ID: newID("al"), RuleID: rule.ID, HostID: f.hostID, Status: newStatus,
			Severity: rule.Severity, Summary: f.summary, LabelsJSON: f.labelsJSON,
			Value: f.value, Threshold: f.threshold, StartedAt: now, LastSeenAt: now,
		}
		if err := insertAlertInstance(ctx, tx, &inst); err != nil {
			return err
		}
		eventType := "pending"
		if newStatus == statusFiring {
			eventType = "firing"
		}
		if err := insertSystemAlertEvent(ctx, tx, inst.ID, eventType, inst.Summary, now); err != nil {
			return err
		}
		if tr == TransitionCreateFiring {
			enqueued, err := e.emitNotification(ctx, tx, rule, &inst, hostFor(hostsByID, inst.HostID), silences, channels, now, eventAlertFired, "fired")
			if err != nil {
				return err
			}
			if enqueued > 0 {
				if err := markNotified(ctx, tx, inst.ID, now); err != nil {
					return err
				}
				inst.LastNotifiedAt = &now
			}
		}
	}
	return nil
}

func applyFinding(inst *AlertInstance, f finding, severity string, now time.Time) {
	inst.Severity = severity
	inst.Summary = f.summary
	inst.Value = f.value
	inst.Threshold = f.threshold
	inst.LabelsJSON = f.labelsJSON
	inst.LastSeenAt = now
}

func hostFor(hostsByID map[string]HostSnapshot, hostID *string) *HostSnapshot {
	if hostID == nil {
		return nil
	}
	h, ok := hostsByID[*hostID]
	if !ok {
		return nil
	}
	return &h
}

func updateActiveInstance(ctx context.Context, tx pgx.Tx, id string, f finding, severity string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE config.alert_instances
		SET last_seen_at=$2, value=$3, threshold=$4, summary=$5, severity=$6, labels_json=$7::jsonb
		WHERE id=$1`, id, now, f.value, f.threshold, f.summary, severity, string(f.labelsJSON))
	return err
}

func updateInstanceToFiring(ctx context.Context, tx pgx.Tx, id string, f finding, severity string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE config.alert_instances
		SET status='firing', last_seen_at=$2, value=$3, threshold=$4, summary=$5, severity=$6, labels_json=$7::jsonb
		WHERE id=$1`, id, now, f.value, f.threshold, f.summary, severity, string(f.labelsJSON))
	return err
}

func insertAlertInstance(ctx context.Context, tx pgx.Tx, inst *AlertInstance) error {
	_, err := tx.Exec(ctx, `INSERT INTO config.alert_instances
		(id, rule_id, host_id, status, severity, summary, labels_json, value, threshold, started_at, last_seen_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11)`,
		inst.ID, inst.RuleID, inst.HostID, inst.Status, inst.Severity, inst.Summary,
		string(rawJSONOr(inst.LabelsJSON, "{}")), inst.Value, inst.Threshold, inst.StartedAt, inst.LastSeenAt)
	return err
}

func insertSystemAlertEvent(ctx context.Context, tx pgx.Tx, alertID, typ, message string, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO config.alert_events(alert_id, ts, type, message, actor)
		VALUES ($1,$2,$3,$4,'system')`, alertID, now, typ, message)
	return err
}

func markNotified(ctx context.Context, tx pgx.Tx, alertID string, now time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE config.alert_instances SET last_notified_at=$2 WHERE id=$1`, alertID, now)
	return err
}

// emitNotification applies silence/maintenance suppression, enqueues outbox
// rows for enabled channels, and records the corresponding alert event. It
// returns the number of enqueued deliveries.
func (e *Engine) emitNotification(ctx context.Context, tx pgx.Tx, rule Rule, inst *AlertInstance, host *HostSnapshot, silences []Silence, channels map[string]bool, now time.Time, event, kind string) (int, error) {
	hostID := ""
	if inst.HostID != nil {
		hostID = *inst.HostID
	}
	groupID := ""
	var maintenanceUntil *time.Time
	if host != nil {
		if host.GroupID != nil {
			groupID = *host.GroupID
		}
		maintenanceUntil = host.MaintenanceUntil
	}
	reason := SuppressionReason(SuppressInput{
		Now: now, AlertID: inst.ID, RuleID: rule.ID, HostID: hostID, GroupID: groupID,
		AlertSilenceUntil: inst.SilenceUntil, MaintenanceUntil: maintenanceUntil, Silences: silences,
	})
	if reason != "" {
		msg := fmt.Sprintf("通知已抑制（%s）：%s", reason, inst.Summary)
		if err := insertSystemAlertEvent(ctx, tx, inst.ID, "notification_suppressed", msg, now); err != nil {
			return 0, err
		}
		return 0, nil
	}
	ruleChannels := parseChannelIDs(rule.ChannelsJSON)
	enabledIDs := make([]string, 0, len(ruleChannels))
	for _, id := range ruleChannels {
		if channels[id] {
			enabledIDs = append(enabledIDs, id)
		}
	}
	if len(enabledIDs) == 0 {
		// An empty channels_json intentionally means "do not notify"; never
		// fall back to broadcasting to all channels.
		return 0, nil
	}
	hostName := ""
	if host != nil {
		hostName = host.Name
	}
	payload, err := buildDeliveryPayload(event, alertPayloadMap(inst, rule.Name, hostName), now)
	if err != nil {
		return 0, err
	}
	for _, channelID := range enabledIDs {
		deliveryID := newID("dlv")
		if _, err := tx.Exec(ctx, `INSERT INTO config.notification_deliveries
			(id, channel_id, alert_id, status, attempts, last_error, created_at, updated_at,
			 event_type, payload_json, next_attempt_at)
			VALUES ($1,$2,$3,'pending',0,'',$4,$4,$5,$6::jsonb,$4)`,
			deliveryID, channelID, inst.ID, now, event, string(payload)); err != nil {
			return 0, err
		}
	}
	msg := fmt.Sprintf("已入队 %d 个通知渠道（%s）", len(enabledIDs), kind)
	if err := insertSystemAlertEvent(ctx, tx, inst.ID, "notify", msg, now); err != nil {
		return 0, err
	}
	return len(enabledIDs), nil
}

func alertPayloadMap(inst *AlertInstance, ruleName, hostName string) map[string]any {
	item := AlertItem{AlertInstance: *inst, RuleName: ruleName, HostName: hostName}
	return item.json()
}
