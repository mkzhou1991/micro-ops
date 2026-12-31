package alerts

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	deliveryStatusPending = "pending"
	deliveryStatusSending = "sending"
	deliveryStatusSent    = "sent"
	deliveryStatusFailed  = "failed"

	// initial attempt + 3 retries (1s / 5s / 30s backoff).
	maxDeliveryAttempts = 4
	deliveryBatchSize   = 20
)

var deliveryRetryBackoff = []time.Duration{time.Second, 5 * time.Second, 30 * time.Second}

// deliveryRetryPlan is the pure retry policy evaluated after a failed attempt.
// attemptsAfter is the number of attempts already made, including the failure
// that just occurred. Only the first three failures schedule retries with the
// 1s / 5s / 30s backoff; the fourth failure finalizes as failed.
func deliveryRetryPlan(attemptsAfter int, retryable bool) (string, time.Duration) {
	if retryable && attemptsAfter < maxDeliveryAttempts {
		idx := attemptsAfter - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(deliveryRetryBackoff) {
			idx = len(deliveryRetryBackoff) - 1
		}
		return deliveryStatusPending, deliveryRetryBackoff[idx]
	}
	return deliveryStatusFailed, 0
}

func (e *Engine) deliveryLoop(ctx context.Context) {
	if e.s == nil || e.s.Store == nil {
		return
	}
	recoverCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	if err := e.recoverSendingDeliveries(recoverCtx); err != nil && ctx.Err() == nil {
		e.log.Error("recover in-flight notification deliveries failed", "error", err)
	}
	cancel()

	e.runDeliveryTick(ctx)
	interval := e.workerTick
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.runDeliveryTick(ctx)
		}
	}
}

// recoverSendingDeliveries returns deliveries interrupted by a crash to the
// pending queue. The single-controller deployment makes this safe at startup.
func (e *Engine) recoverSendingDeliveries(ctx context.Context) error {
	_, err := e.s.Store.Pool.Exec(ctx,
		`UPDATE config.notification_deliveries SET status='pending', updated_at=now() WHERE status='sending'`)
	return err
}

func (e *Engine) runDeliveryTick(ctx context.Context) {
	tickCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := e.processDeliveryBatch(tickCtx)
		if err != nil {
			if ctx.Err() == nil {
				e.log.Error("notification delivery batch failed", "error", err)
			}
			return
		}
		if n == 0 {
			return
		}
	}
}

// processDeliveryBatch claims up to deliveryBatchSize due rows inside one
// transaction and then sends them outside the transaction. Rows are claimed
// with SKIP LOCKED so a second controller process cannot double-claim.
func (e *Engine) processDeliveryBatch(ctx context.Context) (int, error) {
	var ids []string
	err := e.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM config.notification_deliveries
			WHERE status='pending' AND next_attempt_at <= now()
			ORDER BY created_at ASC, id ASC
			LIMIT $1 FOR UPDATE SKIP LOCKED`, deliveryBatchSize)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		if len(ids) == 0 {
			return nil
		}
		_, err = tx.Exec(ctx,
			`UPDATE config.notification_deliveries SET status='sending', updated_at=now()
			 WHERE id = ANY($1) AND status='pending'`, ids)
		return err
	})
	if err != nil {
		return 0, err
	}
	if len(ids) == 0 {
		return 0, nil
	}
	for _, id := range ids {
		e.processClaimedDelivery(ctx, id)
	}
	return len(ids), nil
}

func (e *Engine) processClaimedDelivery(ctx context.Context, deliveryID string) {
	var (
		channelID, channelName, channelType, configEnc string
		eventType, payloadRaw                          string
		attempts                                       int
		channelEnabled                                 bool
	)
	err := e.s.Store.Pool.QueryRow(ctx, `
		SELECT d.channel_id, COALESCE(d.event_type, ''), d.payload_json::text, d.attempts,
			c.name, c.type, c.config_enc, c.enabled
		FROM config.notification_deliveries d
		JOIN config.notification_channels c ON c.id = d.channel_id
		WHERE d.id = $1 AND d.status = 'sending'`, deliveryID).
		Scan(&channelID, &eventType, &payloadRaw, &attempts,
			&channelName, &channelType, &configEnc, &channelEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return
	}
	if err != nil {
		if ctx.Err() == nil {
			e.log.Error("load claimed notification delivery failed", "delivery_id", deliveryID, "error", err)
		}
		return
	}
	now := time.Now().UTC()
	payload, perr := refreshPayload([]byte(payloadRaw), eventType, now)
	var sendErr *sendError
	if perr != nil {
		sendErr = permanentSendError("通知载荷无效")
	} else {
		sendCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		sendErr = sendChannel(sendCtx, e.allowed, e.s.Key, &channelForSend{
			ID: channelID, Name: channelName, Type: channelType,
			Enabled: channelEnabled, ConfigEnc: configEnc,
		}, payload)
		cancel()
	}
	attemptsAfter := attempts + 1
	status := deliveryStatusSent
	lastError := ""
	nextAttemptAt := now
	var sentAt any = now
	if sendErr != nil {
		lastError = truncateString(sanitizeSingleLine(sendErr.Error()), 512)
		if lastError == "" {
			lastError = "通知发送失败"
		}
		var delay time.Duration
		status, delay = deliveryRetryPlan(attemptsAfter, sendErr.retryable)
		nextAttemptAt = now.Add(delay)
		sentAt = nil
	}
	// Use a non-cancelled context for recording the outcome so a shutdown in
	// the middle of a send does not strand the row in 'sending'.
	updateCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err = e.s.Store.Pool.Exec(updateCtx, `UPDATE config.notification_deliveries
		SET status=$2, attempts=$3, last_error=$4, next_attempt_at=$5, updated_at=$6, sent_at=$7
		WHERE id=$1 AND status='sending'`,
		deliveryID, status, attemptsAfter, lastError, nextAttemptAt, now, sentAt)
	if err != nil {
		e.log.Error("record notification delivery outcome failed", "delivery_id", deliveryID, "error", err)
		return
	}
	if status == deliveryStatusFailed {
		e.log.Warn("notification delivery failed permanently",
			"delivery_id", deliveryID, "channel_id", channelID, "attempts", attemptsAfter,
			"error", strings.TrimSpace(lastError))
	}
}
