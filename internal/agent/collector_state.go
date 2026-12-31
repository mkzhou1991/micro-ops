package agent

import "sync"

var collectorOnce sync.Once
var defaultCollector *Collector

// NewCollector returns a process-wide collector because its rate deltas have
// state across scrapes.
func NewCollector(version string) *Collector {
	collectorOnce.Do(func() {
		hostname, _ := hostnameForCollector()
		defaultCollector = &Collector{Version: version, Hostname: hostname}
	})
	return defaultCollector
}

func (c *Collector) Collect() (string, error) {
	// The scraper invokes one collection at a time per agent; the mutex in the
	// state wrapper keeps concurrent requests safe.
	return c.collectSafe()
}

func (c *Collector) HostInfo() HostInfo { return collectHostInfo(c.Version) }
