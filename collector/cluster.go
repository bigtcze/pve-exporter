package collector

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

func (c *ProxmoxCollector) collectClusterMetrics(ch chan<- prometheus.Metric) {
	result, err := fetchJSON[clusterStatusResponse](c, "/cluster/status")
	if err != nil {
		c.logger.Error("failed to fetch cluster status", "error", err)
		return
	}

	var nodesTotal, fallbackNodesTotal, nodesOnline int
	var hasClusterEntry bool
	for _, item := range result.Data {
		switch item.Type {
		case "cluster":
			ch <- prometheus.MustNewConstMetric(c.clusterQuorate, prometheus.GaugeValue, float64(item.Quorate))
			nodesTotal = item.Nodes
			hasClusterEntry = true
		case "node":
			fallbackNodesTotal++
			if item.Online == 1 {
				nodesOnline++
			}
		}
	}

	if !hasClusterEntry {
		ch <- prometheus.MustNewConstMetric(c.clusterQuorate, prometheus.GaugeValue, 1)
		nodesTotal = fallbackNodesTotal
	}

	ch <- prometheus.MustNewConstMetric(c.clusterNodesTotal, prometheus.GaugeValue, float64(nodesTotal))
	ch <- prometheus.MustNewConstMetric(c.clusterNodesOnline, prometheus.GaugeValue, float64(nodesOnline))

	haResult, err := fetchJSON[haResourcesResponse](c, "/cluster/ha/resources")
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.haResourcesTotal, prometheus.GaugeValue, 0)
		ch <- prometheus.MustNewConstMetric(c.haResourcesActive, prometheus.GaugeValue, 0)
		return
	}

	var haTotal, haActive int
	for _, res := range haResult.Data {
		haTotal++
		if res.State == "started" {
			haActive++
		}
	}

	ch <- prometheus.MustNewConstMetric(c.haResourcesTotal, prometheus.GaugeValue, float64(haTotal))
	ch <- prometheus.MustNewConstMetric(c.haResourcesActive, prometheus.GaugeValue, float64(haActive))
}

// collectReplicationMetrics reads the job state from the per-node endpoints, because
// /cluster/replication returns only configuration. A failed node omits its own jobs.
func (c *ProxmoxCollector) collectReplicationMetrics(ch chan<- prometheus.Metric, nodes []string) {
	configured, err := fetchJSON[replicationResponse](c, "/cluster/replication")
	if err != nil {
		c.logger.Error("failed to fetch replication status", "error", err)
		return
	}
	// Without any job, the per-node requests would only take cluster-wide pmxcfs locks for nothing.
	if len(configured.Data) == 0 {
		return
	}

	// Without quorum the per-node endpoint cannot take the cluster lock and stalls until it fails.
	// /cluster/status needs Sys.Audit on /; if it is forbidden, replication still runs.
	if status, err := fetchJSON[clusterStatusResponse](c, "/cluster/status"); err != nil {
		c.logger.Error("failed to fetch cluster status for replication", "error", err)
	} else if !clusterHasQuorum(status) {
		c.logger.Error("replication status is skipped because the cluster has no quorum")
		return
	}

	// Nodes are queried one at a time, because every request takes the same cluster-wide lock
	// and a waiting request sleeps before it retries.
	//
	// A guest that migrates during the scrape can be listed by two nodes. The labels have
	// no node, so a second series with the same labels would fail the whole gather.
	seen := make(map[string]bool)
	for _, node := range nodes {
		result, err := fetchJSON[replicationResponse](c, apiPathf("/nodes/%s/replication", node))
		if err != nil {
			c.logger.Error("failed to fetch replication status", "node", node, "error", err)
			continue
		}
		for _, job := range result.Data {
			if seen[job.ID] {
				continue
			}
			seen[job.ID] = true

			guest := job.Guest.String()
			if job.LastSync > 0 {
				ch <- prometheus.MustNewConstMetric(c.replicationLastSync, prometheus.GaugeValue, float64(job.LastSync), guest, job.ID)
			}
			// An absent duration means no run has ended yet, which is not a zero duration.
			if job.Duration != nil {
				ch <- prometheus.MustNewConstMetric(c.replicationDuration, prometheus.GaugeValue, *job.Duration, guest, job.ID)
			}
			// An absent fail_count means the state is unknown, so no status is reported.
			if job.FailCount != nil {
				status := 1.0
				if *job.FailCount > 0 || job.Error != "" {
					status = 0
				}
				ch <- prometheus.MustNewConstMetric(c.replicationStatus, prometheus.GaugeValue, status, guest, job.ID)
			}
		}
	}
}

// clusterHasQuorum reports false only when the cluster entry says not quorate. A status
// without a cluster entry is a standalone node, which has no quorum requirement.
func clusterHasQuorum(status clusterStatusResponse) bool {
	for _, item := range status.Data {
		if item.Type == "cluster" {
			return item.Quorate == 1
		}
	}
	return true
}

func (c *ProxmoxCollector) collectCertificateMetrics(ch chan<- prometheus.Metric, nodes []string) {
	var wg sync.WaitGroup
	for _, node := range nodes {
		wg.Add(1)
		go func(nodeName string) {
			defer wg.Done()

			result, err := fetchJSON[certificatesResponse](c, apiPathf("/nodes/%s/certificates/info", nodeName))
			if err != nil {
				c.logger.Error("failed to fetch certificates", "node", nodeName, "error", err)
				return
			}

			now := time.Now().Unix()
			for _, cert := range result.Data {
				if cert.Filename == "pveproxy-ssl.pem" || cert.Filename == "pve-ssl.pem" {
					expirySeconds := float64(cert.NotAfter - now)
					ch <- prometheus.MustNewConstMetric(c.certificateExpiry, prometheus.GaugeValue, expirySeconds, nodeName)
					return
				}
			}

			if len(result.Data) > 0 {
				expirySeconds := float64(result.Data[0].NotAfter - now)
				ch <- prometheus.MustNewConstMetric(c.certificateExpiry, prometheus.GaugeValue, expirySeconds, nodeName)
			}
		}(node)
	}
	wg.Wait()
}
