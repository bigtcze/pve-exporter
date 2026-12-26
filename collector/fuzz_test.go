package collector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/procfs/blockdevice"
)

// virtualPrefixes are the device-name prefixes the collector never exports.
var virtualPrefixes = []string{"loop", "ram", "zd", "dm-"}

// standardPartition matches only names that isPartition also classifies as
// partitions, so a match in the output is a collector bug. The sd branch allows
// one or two letters: two letters cannot contain "nvme", so isPartition uses its
// trailing-digit rule for them. The NVMe digit count is bounded so the regexp does
// not match suffixes that isPartition's strconv.Atoi rejects as overflow.
var standardPartition = regexp.MustCompile(`^(sd[a-z]{1,2}[0-9]+|nvme[0-9]+n[0-9]+p[0-9]{1,3})$`)

// hasVirtualPrefix reports whether device is a virtual device the collector skips.
func hasVirtualPrefix(device string) bool {
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(device, p) {
			return true
		}
	}
	return false
}

// writeMetric serializes an emitted metric. A metric that cannot be written is
// a collector bug, so it fails the test.
func writeMetric(tb testing.TB, m prometheus.Metric) *dto.Metric {
	tb.Helper()
	var out dto.Metric
	if err := m.Write(&out); err != nil {
		tb.Fatalf("write metric %s: %v", m.Desc(), err)
	}
	return &out
}

// FuzzSmartData feeds arbitrary bytes to the SMART JSON reader. encoding/json is
// the oracle for acceptance: a rejected document must emit nothing. An accepted
// one emits one health series per disk that reports healthy, and one
// percentage_used series per NVMe disk that reports percentage_used.
func FuzzSmartData(f *testing.F) {
	path := filepath.Join(f.TempDir(), "smart.json")
	setSmartPaths(f, path, filepath.Join(f.TempDir(), "absent"))
	for _, seed := range []string{
		smartFixture,
		`{"hostname": "pve1", "disks": [`,
		`{"hostname": "pve1", "disks": [{"device": "nvme0n1", "type": "nvme", "healthy": "1"}]}`,
		`{"disks": [{"device": "nvme0n1", "type": "nvme", "healthy": 1, "percentage_used": -1}]}`,
		`{"disks": [{"device": "sda", "type": "sata", "healthy": 1, "percentage_used": 50}]}`,
		// No healthy, no health log and no other field: no series at all.
		`{"disks": [{"device": "nvme0n1", "type": "nvme"}, {"device": "sda", "type": "sata", "healthy": null}]}`,
	} {
		f.Add([]byte(seed))
	}
	c := newLocalCollector(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		metrics := collectMetrics(c.collectSmartMetrics)

		var doc SmartData
		if err := json.Unmarshal(data, &doc); err != nil {
			if len(metrics) != 0 {
				t.Fatalf("invalid SMART JSON emitted %d metrics", len(metrics))
			}
			return
		}

		wantHealth, wantPercentage := 0, 0
		for _, d := range doc.Disks {
			if d.Healthy != nil {
				wantHealth++
			}
			if d.Type == "nvme" && d.PercentageUsed != nil {
				wantPercentage++
			}
		}
		health, percentage := 0, 0
		for _, m := range metrics {
			out := writeMetric(t, m)
			switch m.Desc() {
			case c.diskHealth:
				health++
			case c.diskPercentageUsed:
				if got := metricLabel(out, "type"); got != "nvme" {
					t.Fatalf("percentage_used emitted for type %q, want only nvme", got)
				}
				percentage++
			}
		}
		if health != wantHealth {
			t.Fatalf("health series = %d, want one per disk that reports healthy (%d)", health, wantHealth)
		}
		if percentage != wantPercentage {
			t.Fatalf("percentage_used series = %d, want one per NVMe disk that reports it (%d)", percentage, wantPercentage)
		}
	})
}

// FuzzSensors feeds arbitrary `sensors -j` output through the injected command.
// Invalid JSON must emit nothing. Every other series must use one of the four
// sensor descriptors and carry the local node label.
func FuzzSensors(f *testing.F) {
	orig := sensorsCommand
	f.Cleanup(func() { sensorsCommand = orig })
	for _, seed := range []string{
		sensorsFixture,
		`{"coretemp": {"temp1_input": `,
		`[]`,
		`null`,
		`{"chip": {"Adapter": 1, "temp1_input": "hot"}}`,
		`{"chip": {"power1_average": 5, "fan1_input": 7}}`,
	} {
		f.Add([]byte(seed))
	}
	c := newLocalCollector(f)
	host := getHostname()
	sensorDescs := []*prometheus.Desc{c.sensorTemperature, c.sensorFanRPM, c.sensorVoltage, c.sensorPower}
	f.Fuzz(func(t *testing.T, data []byte) {
		sensorsCommand = func() ([]byte, error) { return data, nil }
		metrics := collectMetrics(c.collectSensorsMetrics)

		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			if len(metrics) != 0 {
				t.Fatalf("invalid sensors JSON emitted %d metrics", len(metrics))
			}
			return
		}
		for _, m := range metrics {
			if !slices.Contains(sensorDescs, m.Desc()) {
				t.Fatalf("unexpected sensor descriptor %s", m.Desc())
			}
			if got := metricLabel(writeMetric(t, m), "node"); got != host {
				t.Fatalf("node label = %q, want %q", got, host)
			}
		}
	})
}

// FuzzDiskstats writes arbitrary bytes to a diskstats file under a temp proc
// mount point. The procfs parser decides whether the file is accepted. A rejected
// file must emit nothing. An accepted file must emit no series for virtual devices
// or standard partition names. Each row of any other non-partition device must
// yield one series per descriptor. Emitted counters must be non-negative.
func FuzzDiskstats(f *testing.F) {
	procDir := f.TempDir()
	overrideString(f, &procMountPoint, procDir)
	for _, seed := range []string{
		diskstatsFixture,
		diskstatsMalformedFixture,
		"   7       0 loop0 1 0 8 0 0 0 0 0 0 0 0\n  252       0 dm-0 1 0 8 0 0 0 0 0 0 0 0\n   8       1 sda1 1 0 8 0 0 0 0 0 0 0 0\n",
		// Virtual names ending in a letter pass isPartition, so only the prefix guard drops them.
		"   1       0 ramdisk 1 0 8 0 0 0 0 0 0 0 0\n 230       0 zdx 1 0 8 0 0 0 0 0 0 0 0\n",
		// A repeated device name: the kernel never produces one, but the parser accepts it.
		"   8       0 sda 1 0 2 0 0 0 0 0 0 0 0\n   8       0 sda 9 0 9 0 0 0 0 0 0 0 0\n",
		// Names where isPartition's parsing differs from the standard rules: a signed
		// NVMe suffix (nvme0n1p+1), an NVMe suffix too long for Atoi
		// (nvmep99999999999999999999), and an sd name containing "nvme" (sdnvmepa1).
		// Each row has 14 fields. The collector's output must pass the checks.
		"   8       0 nvme0n1p+1 1 0 8 0 0 0 0 0 0 0 0\n 259       0 nvmep99999999999999999999 1 0 8 0 0 0 0 0 0 0 0\n   8       3 sdnvmepa1 1 0 8 0 0 0 0 0 0 0 0\n",
		"   8       1 nvme0n1p1 1 0 8 0 0 0 0 0 0 0 0\n   8       2 sdb1 1 0 8 0 0 0 0 0 0 0 0\n",
	} {
		f.Add([]byte(seed))
	}
	c := newLocalCollector(f)
	host := getHostname()
	groupDescs := []*prometheus.Desc{c.diskReadBytes, c.diskWriteBytes, c.diskReadsCompleted, c.diskWritesCompleted, c.diskIOTime}
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(filepath.Join(procDir, "diskstats"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectDiskIOMetrics(ch, host) })

		fs, err := blockdevice.NewFS(procDir, "")
		if err != nil {
			t.Fatal(err)
		}
		stats, err := fs.ProcDiskstats()
		if err != nil {
			if len(metrics) != 0 {
				t.Fatalf("rejected diskstats emitted %d metrics", len(metrics))
			}
			return
		}

		// Each row of a device that is neither virtual nor a partition contributes one
		// series per descriptor, so a device named by n rows must have n for each.
		// Exclusion uses isPartition, the production rule. If isPartition returns
		// false for a standard partition name, the emitted check below catches it. If
		// it returns true for a disk, this check skips that disk;
		// TestDiskIOFromDiskstatsFixture covers that direction.
		rows := make(map[string]int)
		for _, s := range stats {
			rows[s.DeviceName]++
		}
		seen := make(map[string]map[*prometheus.Desc]int)
		for _, m := range metrics {
			if !slices.Contains(groupDescs, m.Desc()) {
				t.Fatalf("unexpected diskstats descriptor %s", m.Desc())
			}
			out := writeMetric(t, m)
			device := metricLabel(out, "device")
			// Only standard names are checked. An emitted non-standard partition name
			// (sdabc1) is missed here, and the completeness check skips partitions.
			if hasVirtualPrefix(device) || standardPartition.MatchString(device) {
				t.Fatalf("emitted excluded device %q", device)
			}
			if out.GetCounter().GetValue() < 0 {
				t.Fatalf("negative counter for device %q", device)
			}
			if seen[device] == nil {
				seen[device] = make(map[*prometheus.Desc]int)
			}
			seen[device][m.Desc()]++
		}
		for device, n := range rows {
			if hasVirtualPrefix(device) || isPartition(device) {
				continue
			}
			for _, d := range groupDescs {
				if got := seen[device][d]; got != n {
					t.Fatalf("device %q has %d series for %s, want %d (one per row)", device, got, d, n)
				}
			}
		}
	})
}
