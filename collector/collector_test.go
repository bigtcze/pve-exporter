package collector

import (
	"io"
	"log/slog"
	"testing"

	"github.com/bigtcze/pve-exporter/config"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func TestNewProxmoxCollector(t *testing.T) {
	cfg := &config.ProxmoxConfig{
		Host: "localhost",
		User: "root@pam",
	}

	c := NewProxmoxCollector(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if c == nil {
		t.Fatal("NewProxmoxCollector returned nil")
	}
}

// findMetricValue returns the value of the first series of name whose labels
// include every pair in labels. Use it only for targeted failure-path checks;
// full-scrape value and label contracts live in scrape_contract_test.go.
func findMetricValue(metrics []*dto.MetricFamily, name string, labels map[string]string) (float64, bool) {
	for _, mf := range metrics {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			match := true
			for k, v := range labels {
				found := false
				for _, l := range m.GetLabel() {
					if l.GetName() == k && l.GetValue() == v {
						found = true
						break
					}
				}
				if !found {
					match = false
					break
				}
			}
			if match {
				if m.GetGauge() != nil {
					return m.GetGauge().GetValue(), true
				}
				if m.GetCounter() != nil {
					return m.GetCounter().GetValue(), true
				}
			}
		}
	}
	return 0, false
}

// gatherMetrics gathers through a pedantic registry, so descriptor and
// duplicate-series inconsistencies fail every test that uses it.
func gatherMetrics(t *testing.T, c *ProxmoxCollector) []*dto.MetricFamily {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	metrics, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather failed: %v", err)
	}
	return metrics
}
