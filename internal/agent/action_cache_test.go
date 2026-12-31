package agent

import (
	"testing"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
)

func TestActionCacheDeduplicatesByJobID(t *testing.T) {
	a := &Agent{actionHistory: map[string]*agentActionEntry{}}
	if cached, skip := a.beginAction("job-1"); skip || cached != nil {
		t.Fatal("first execution must not be skipped")
	}
	if cached, skip := a.beginAction("job-1"); !skip || cached != nil {
		t.Fatal("in-flight duplicate must be skipped without cached result")
	}
	res := &agentv1.ActionResult{JobId: "job-1", Status: "success", ResultJson: `{"ok":true}`}
	a.finishAction("job-1", res)
	cached, skip := a.beginAction("job-1")
	if !skip || cached == nil || cached.Status != "success" {
		t.Fatal("completed duplicate must return cached result")
	}
	if cached == res {
		t.Fatal("cached result must be copied to avoid mutation")
	}
	if _, skip := a.beginAction("job-2"); skip {
		t.Fatal("different job id must execute")
	}
}
