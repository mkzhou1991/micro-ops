package alerts

import (
	"context"
	"time"
)

const retentionBatchSize = 5000

// alertRetentionCutoff returns the instant before which resolved alerts may be
// purged. Days <= 0 disables retention cleanup.
func alertRetentionCutoff(now time.Time, days int) time.Time {
	if days <= 0 {
		return time.Time{}
	}
	return now.UTC().Add(-time.Duration(days) * 24 * time.Hour)
}

// retentionLoop purges expired, resolved alert history in bounded batches.
// It runs once at startup and then every six hours. Open alerts are never
// deleted; notification outbox rows still pending/sending are never deleted.
func (e *Engine) retentionLoop(ctx context.Context) {
	if e.retentionDays <= 0 {
		return
	}
	e.runRetention(ctx)
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.runRetention(ctx)
		}
	}
}

func (e *Engine) runRetention(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	alertsDeleted, deliveriesDeleted, silencesDeleted, err := e.purgeExpired(rctx, time.Now().UTC(), e.retentionDays, 40)
	if err != nil {
		if ctx.Err() == nil {
			e.log.Warn("alert retention cleanup failed", "error", err, "alerts_deleted", alertsDeleted)
		}
		return
	}
	if alertsDeleted+deliveriesDeleted+silencesDeleted > 0 {
		e.log.Info("alert retention cleanup completed",
			"alerts_deleted", alertsDeleted, "deliveries_deleted", deliveriesDeleted,
			"silences_deleted", silencesDeleted, "retention_days", e.retentionDays)
	}
}

// purgeExpired removes terminal history older than the retention cutoff. Each
// DELETE is limited to retentionBatchSize rows per batch and bounded by
// maxBatches, so a large purge can never hold long locks or starve evaluation.
func (e *Engine) purgeExpired(ctx context.Context, now time.Time, days, maxBatches int) (alertsDeleted, deliveriesDeleted, silencesDeleted int64, err error) {
	cutoff := alertRetentionCutoff(now, days)
	if cutoff.IsZero() {
		return 0, 0, 0, nil
	}
	if maxBatches <= 0 {
		maxBatches = 1
	}
	pool := e.s.Store.Pool
	for i := 0; i < maxBatches; i++ {
		tag, execErr := pool.Exec(ctx, `DELETE FROM config.alert_instances WHERE id IN (
			SELECT id FROM config.alert_instances
			WHERE status = 'resolved' AND resolved_at IS NOT NULL AND resolved_at < $1
			ORDER BY resolved_at ASC LIMIT $2)`, cutoff, retentionBatchSize)
		if execErr != nil {
			return alertsDeleted, deliveriesDeleted, silencesDeleted, execErr
		}
		n := tag.RowsAffected()
		alertsDeleted += n
		if n < retentionBatchSize {
			break
		}
	}
	for i := 0; i < maxBatches; i++ {
		tag, execErr := pool.Exec(ctx, `DELETE FROM config.notification_deliveries WHERE id IN (
			SELECT id FROM config.notification_deliveries
			WHERE status IN ('sent','failed') AND created_at < $1
			ORDER BY created_at ASC LIMIT $2)`, cutoff, retentionBatchSize)
		if execErr != nil {
			return alertsDeleted, deliveriesDeleted, silencesDeleted, execErr
		}
		n := tag.RowsAffected()
		deliveriesDeleted += n
		if n < retentionBatchSize {
			break
		}
	}
	for i := 0; i < maxBatches; i++ {
		tag, execErr := pool.Exec(ctx, `DELETE FROM config.silences WHERE id IN (
			SELECT id FROM config.silences WHERE ends_at < $1
			ORDER BY ends_at ASC LIMIT $2)`, cutoff, retentionBatchSize)
		if execErr != nil {
			return alertsDeleted, deliveriesDeleted, silencesDeleted, execErr
		}
		n := tag.RowsAffected()
		silencesDeleted += n
		if n < retentionBatchSize {
			break
		}
	}
	return alertsDeleted, deliveriesDeleted, silencesDeleted, nil
}
