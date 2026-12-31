package agent

import (
	"time"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"google.golang.org/protobuf/proto"
)

const actionDedupTTL = 24 * time.Hour

type agentActionEntry struct {
	inFlight  bool
	result    *agentv1.ActionResult
	completed time.Time
}

func (a *Agent) pruneActionHistoryLocked(now time.Time) {
	for id, entry := range a.actionHistory {
		if !entry.inFlight && !entry.completed.IsZero() && now.Sub(entry.completed) > actionDedupTTL {
			delete(a.actionHistory, id)
		}
	}
	// Bound memory even under a flood of unique job IDs.
	if len(a.actionHistory) > 4096 {
		var oldestID string
		var oldest time.Time
		for id, entry := range a.actionHistory {
			if entry.inFlight || entry.completed.IsZero() {
				continue
			}
			if oldestID == "" || entry.completed.Before(oldest) {
				oldestID, oldest = id, entry.completed
			}
		}
		if oldestID != "" {
			delete(a.actionHistory, oldestID)
		}
	}
}

// beginAction returns (cachedResult, skip). A completed job returns its cached
// ActionResult; an in-flight duplicate returns (nil, true) and must not execute
// again. New jobs return (nil, false).
func (a *Agent) beginAction(jobID string) (*agentv1.ActionResult, bool) {
	if jobID == "" {
		return nil, false
	}
	a.actionMu.Lock()
	defer a.actionMu.Unlock()
	now := time.Now()
	a.pruneActionHistoryLocked(now)
	if entry, ok := a.actionHistory[jobID]; ok {
		if entry.result != nil {
			copyRes, _ := proto.Clone(entry.result).(*agentv1.ActionResult)
			return copyRes, true
		}
		if entry.inFlight {
			return nil, true
		}
	}
	a.actionHistory[jobID] = &agentActionEntry{inFlight: true}
	return nil, false
}

func (a *Agent) finishAction(jobID string, res *agentv1.ActionResult) {
	if jobID == "" {
		return
	}
	a.actionMu.Lock()
	defer a.actionMu.Unlock()
	if res == nil {
		delete(a.actionHistory, jobID)
		return
	}
	copyRes, _ := proto.Clone(res).(*agentv1.ActionResult)
	a.actionHistory[jobID] = &agentActionEntry{result: copyRes, completed: time.Now()}
	a.pruneActionHistoryLocked(time.Now())
}
