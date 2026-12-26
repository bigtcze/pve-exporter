package collector

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
		// /cluster/status is forbidden here too, so the quorum check fails open and pve1 and pve2 still emit.
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "permission denied")
	}))
	defer server.Close()
	c := apiTestCollector(t, server, &config.ProxmoxConfig{TokenID: "user@pam!metrics", TokenSecret: "secret"})
	c.logger = slog.New(slog.NewJSONHandler(&logs, nil))

	// pve3 comes first, so a loop that stops at its error would leave pve1 and pve2 unemitted.
	nodes := []string{"pve3", "pve1", "pve2"}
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

func TestReplicationMetricsSkipPerNodeRequests(t *testing.T) {
	const oneJob = `{"data":[{"id":"100-0","type":"local","guest":100,"jobnum":0,"target":"pve2","schedule":"*/15"}]}`
	const noQuorum = `{"data":[{"type":"cluster","name":"pve-cluster","quorate":0,"nodes":2}]}`
	tests := []struct {
		name          string
		status        int
		body          string
		clusterStatus string // empty means /cluster/status is not served (404)
		wantLog       string
	}{
		{name: "no jobs", status: http.StatusOK, body: `{"data":[]}`},
		{name: "cluster list forbidden", status: http.StatusForbidden, body: "permission denied"},
		{name: "no quorum", status: http.StatusOK, body: oneJob, clusterStatus: noQuorum, wantLog: "replication status is skipped because the cluster has no quorum"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var nodeRequests atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api2/json/nodes/") {
					nodeRequests.Add(1)
				}
				if r.URL.Path == "/api2/json/cluster/status" && tc.clusterStatus != "" {
					_, _ = io.WriteString(w, tc.clusterStatus)
					return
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
			var logs bytes.Buffer
			c.logger = slog.New(slog.NewJSONHandler(&logs, nil))

			metrics := collectMetrics(func(ch chan<- prometheus.Metric) {
				c.collectReplicationMetrics(ch, []string{"pve1", "pve2"})
			})
			if len(metrics) != 0 {
				t.Errorf("emitted %d metrics, want none", len(metrics))
			}
			if got := nodeRequests.Load(); got != 0 {
				t.Errorf("made %d per-node replication requests, want 0", got)
			}
			if tc.wantLog != "" && !strings.Contains(logs.String(), tc.wantLog) {
				t.Errorf("log does not contain %q: %s", tc.wantLog, logs.String())
			}
		})
	}
}

func TestReplicationSkipsOfflineNodeThroughCollect(t *testing.T) {
	var offlineRequests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api2/json/nodes":
			// pve3 has no status field: it must still be queried.
			_, _ = io.WriteString(w, `{"data":[{"node":"pve1","status":"online"},{"node":"pve2","status":"offline"},{"node":"pve3"}]}`)
		case "/api2/json/cluster/status":
			_, _ = io.WriteString(w, `{"data":[{"type":"cluster","name":"pve-cluster","quorate":1,"nodes":3}]}`)
		case "/api2/json/cluster/replication":
			_, _ = io.WriteString(w, `{"data":[{"id":"100-0","type":"local","guest":100,"jobnum":0,"target":"pve2","schedule":"*/15"},{"id":"101-0","type":"local","guest":101,"jobnum":0,"target":"pve1","schedule":"*/15"},{"id":"102-0","type":"local","guest":102,"jobnum":0,"target":"pve1","schedule":"*/15"}]}`)
		case "/api2/json/nodes/pve1/replication":
			_, _ = io.WriteString(w, `{"data":[{"id":"100-0","type":"local","guest":100,"jobnum":0,"target":"pve2","schedule":"*/15","vmtype":"qemu","next_sync":1710000900,"last_sync":1710000000,"last_try":1710000000,"fail_count":0,"duration":45.5}]}`)
		case "/api2/json/nodes/pve2/replication":
			offlineRequests.Add(1)
			_, _ = io.WriteString(w, `{"data":[{"id":"101-0","type":"local","guest":101,"jobnum":0,"target":"pve1","schedule":"*/15","vmtype":"qemu","next_sync":1710000900,"last_sync":1710000000,"last_try":1710000000,"fail_count":0,"duration":45.5}]}`)
		case "/api2/json/nodes/pve3/replication":
			_, _ = io.WriteString(w, `{"data":[{"id":"102-0","type":"local","guest":102,"jobnum":0,"target":"pve1","schedule":"*/15","vmtype":"qemu","next_sync":1710000900,"last_sync":1710000000,"last_try":1710000000,"fail_count":0,"duration":45.5}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	c := apiTestCollector(t, server, &config.ProxmoxConfig{TokenID: "user@pam!metrics", TokenSecret: "secret"})
	// Local hardware sources are absent, so Collect is deterministic on any host.
	setSmartPaths(t, filepath.Join(t.TempDir(), "absent.json"), t.TempDir())
	overrideString(t, &arcStatsPath, filepath.Join(t.TempDir(), "absent"))
	origSensors := sensorsCommand
	sensorsCommand = func() ([]byte, error) { return nil, errors.New("sensors not available in test") }
	t.Cleanup(func() { sensorsCommand = origSensors })

	metrics := gatherMetrics(t, c)
	for _, job := range []string{"100-0", "102-0"} {
		if got, ok := findMetricValue(metrics, "pve_replication_status", map[string]string{"job": job}); !ok || got != 1 {
			t.Errorf("job %s status = %v, found %v; want 1", job, got, ok)
		}
	}
	if got, ok := findMetricValue(metrics, "pve_replication_status", map[string]string{"job": "101-0"}); ok {
		t.Errorf("offline node job 101-0 emitted status %v; want omitted", got)
	}
	if got := offlineRequests.Load(); got != 0 {
		t.Errorf("made %d replication requests to the offline node, want 0", got)
	}
}

// Without a cluster entry the node is standalone, so it has no quorum requirement.
func TestClusterHasQuorumWithoutClusterEntry(t *testing.T) {
	if !clusterHasQuorum(clusterStatusResponse{Data: []clusterStatusEntry{{Type: "node", Name: "pve1", Online: 1}}}) {
		t.Fatal("status without a cluster entry reports no quorum, want quorum")
	}
}
