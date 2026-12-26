package collector

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bigtcze/pve-exporter/config"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestReplicationMetricsFromNodeState(t *testing.T) {
	const clusterJobs = `{"data":[
{"id":"100-0","type":"local","guest":100,"jobnum":0,"target":"pve2","schedule":"*/15"},
{"id":"101-0","type":"local","guest":101,"jobnum":0,"target":"pve1","schedule":"*/15"},
{"id":"102-0","type":"local","guest":102,"jobnum":0,"target":"pve2","schedule":"*/15"},
{"id":"103-0","type":"local","guest":103,"jobnum":0,"target":"pve1","schedule":"*/15"},
{"id":"104-0","type":"local","guest":104,"jobnum":0,"target":"pve2","schedule":"*/15"}
]}`
	nodeJobs := map[string]string{
		// 104-0 has config and vmtype/next_sync only, with no state: it must emit no series, not status 1.
		"/api2/json/nodes/pve1/replication": `{"data":[
{"id":"100-0","type":"local","guest":100,"jobnum":0,"target":"pve2","schedule":"*/15","vmtype":"qemu","next_sync":1710000900,"last_sync":1710000000,"last_try":1710000000,"fail_count":0,"duration":45.5},
{"id":"102-0","type":"local","guest":102,"jobnum":0,"target":"pve2","schedule":"*/15","vmtype":"lxc","next_sync":1710000900,"last_sync":0,"last_try":0,"fail_count":0},
{"id":"104-0","type":"local","guest":104,"jobnum":0,"target":"pve2","schedule":"*/15","vmtype":"qemu","next_sync":1710000900}
]}`,
		// 100-0 is also listed here, as it would be for a guest that migrated during the scrape.
		// 101-0 is a failed job with a quoted guest ID, as older Proxmox VE releases return it.
		"/api2/json/nodes/pve2/replication": `{"data":[
{"id":"100-0","type":"local","guest":100,"jobnum":0,"target":"pve2","schedule":"*/15","vmtype":"qemu","next_sync":1710000900,"last_sync":1710000000,"last_try":1710000000,"fail_count":0,"duration":45.5},
{"id":"101-0","type":"local","guest":"101","jobnum":0,"target":"pve1","schedule":"*/15","vmtype":"qemu","next_sync":1710000600,"last_sync":1710000100,"last_try":1710000700,"fail_count":3,"error":"command 'zfs send' failed: exit code 255","duration":10.2}
]}`,
	}

	var logs bytes.Buffer
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api2/json/cluster/replication" {
			_, _ = io.WriteString(w, clusterJobs)
			return
		}
		if body, ok := nodeJobs[r.URL.Path]; ok {
			_, _ = io.WriteString(w, body)
			return
		}
		// pve3 is listed in the cluster's node list but its replication endpoint is forbidden,
		// so its job 103-0 is omitted: the cluster list alone never supplies job state.
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "permission denied")
	}))
	defer server.Close()
	c := apiTestCollector(t, server, &config.ProxmoxConfig{TokenID: "user@pam!metrics", TokenSecret: "secret"})
	c.logger = slog.New(slog.NewJSONHandler(&logs, nil))

	nodes := []string{"pve1", "pve2", "pve3"}
	err := testutil.CollectAndCompare(prometheus.CollectorFunc(func(ch chan<- prometheus.Metric) {
		c.collectReplicationMetrics(ch, nodes)
	}), strings.NewReader(`
# HELP pve_replication_last_sync_timestamp Unix timestamp of last successful replication
# TYPE pve_replication_last_sync_timestamp gauge
pve_replication_last_sync_timestamp{guest="100",job="100-0"} 1710000000
pve_replication_last_sync_timestamp{guest="101",job="101-0"} 1710000100
# HELP pve_replication_duration_seconds Duration of last replication in seconds
# TYPE pve_replication_duration_seconds gauge
pve_replication_duration_seconds{guest="100",job="100-0"} 45.5
pve_replication_duration_seconds{guest="101",job="101-0"} 10.2
# HELP pve_replication_status Replication status (1=OK, 0=error)
# TYPE pve_replication_status gauge
pve_replication_status{guest="100",job="100-0"} 1
pve_replication_status{guest="101",job="101-0"} 0
pve_replication_status{guest="102",job="102-0"} 1
`))
	if err != nil {
		t.Fatal(err)
	}

	output := logs.String()
	if !strings.Contains(output, "failed to fetch replication status") || !strings.Contains(output, `"node":"pve3"`) {
		t.Fatalf("expected a logged replication failure for pve3, got: %s", output)
	}
}

func TestReplicationMetricsSkipNodeRequestsWithoutClusterJobs(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "no jobs", status: http.StatusOK, body: `{"data":[]}`},
		{name: "cluster list forbidden", status: http.StatusForbidden, body: "permission denied"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var nodeRequests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api2/json/nodes/") {
					nodeRequests.Add(1)
				}
				if r.URL.Path != "/api2/json/cluster/replication" {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			c := apiTestCollector(t, server, &config.ProxmoxConfig{TokenID: "user@pam!metrics", TokenSecret: "secret"})

			metrics := collectMetrics(func(ch chan<- prometheus.Metric) {
				c.collectReplicationMetrics(ch, []string{"pve1", "pve2"})
			})
			if len(metrics) != 0 {
				t.Errorf("emitted %d metrics, want none", len(metrics))
			}
			if got := nodeRequests.Load(); got != 0 {
				t.Errorf("made %d per-node replication requests, want 0", got)
			}
		})
	}
}
