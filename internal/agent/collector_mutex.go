package agent

import (
	"os"
	"sync"
)

var collectMu sync.Mutex

func (c *Collector) collectSafe() (string, error) {
	collectMu.Lock()
	defer collectMu.Unlock()
	return c.collectLocked()
}

func hostnameForCollector() (string, error) {
	return os.Hostname()
}
