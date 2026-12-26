package collector

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bigtcze/pve-exporter/config"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// newLocalCollector builds a collector without any Proxmox connection, for
// tests of local-host sources only.
func newLocalCollector(t testing.TB) *ProxmoxCollector {
	t.Helper()
	cfg := &config.ProxmoxConfig{Host: "localhost", Port: 8006, Timeout: time.Second}
	return NewProxmoxCollector(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// overrideString sets a package-level path for the test duration.
func overrideString(t testing.TB, target *string, value string) {
	t.Helper()
	orig := *target
	*target = value
	t.Cleanup(func() { *target = orig })
}

func writeTestFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// ---- lm-sensors ----

const sensorsFixture = `{
  "coretemp-isa-0000": {
    "Adapter": "ISA adapter",
    "Package id 0": {
      "temp1_input": 45.5,
      "temp1_max": 100.0
    },
    "Core 0": {
      "temp2_input": 43.0
    }
  },
  "nct6798-isa-0290": {
    "Adapter": "ISA adapter",
    "fan1": {
      "fan1_input": 1200.0,
      "fan1_min": 300.0
    },
    "in0": {
      "in0_input": 1.104
    },
    "power1": {
      "power1_input": 65.0,
      "power1_average": 60.0
    }
  },
  "amdgpu-pci-0300": {
    "Adapter": "PCI adapter",
    "power1": {
      "power1_average": 12.5
    }
  },
  "broken-chip": "not-an-object"
}`

func TestCollectSensorsMetricsFromFixture(t *testing.T) {
	orig := sensorsCommand
	t.Cleanup(func() { sensorsCommand = orig })
	sensorsCommand = func() ([]byte, error) { return []byte(sensorsFixture), nil }

	host := getHostname()
	// Priority *_input wins over other readings in the same sensor group: the
	// temp1_max value 100 is not exported, and fan1_min is not exported.
	// power1_input (65) wins over power1_average (60) in nct6798; amdgpu has only
	// the fallback average, which is still exported. "broken-chip" is skipped.
	want := fmt.Sprintf(`
# HELP pve_sensor_fan_rpm Hardware sensor fan speed in RPM
# TYPE pve_sensor_fan_rpm gauge
pve_sensor_fan_rpm{adapter="ISA adapter",chip="nct6798-isa-0290",node=%[1]q,sensor="fan1"} 1200
# HELP pve_sensor_power_watts Hardware sensor power consumption in Watts
# TYPE pve_sensor_power_watts gauge
pve_sensor_power_watts{adapter="PCI adapter",chip="amdgpu-pci-0300",node=%[1]q,sensor="power1"} 12.5
pve_sensor_power_watts{adapter="ISA adapter",chip="nct6798-isa-0290",node=%[1]q,sensor="power1"} 65
# HELP pve_sensor_temperature_celsius Hardware sensor temperature in Celsius
# TYPE pve_sensor_temperature_celsius gauge
pve_sensor_temperature_celsius{adapter="ISA adapter",chip="coretemp-isa-0000",node=%[1]q,sensor="Core 0"} 43
pve_sensor_temperature_celsius{adapter="ISA adapter",chip="coretemp-isa-0000",node=%[1]q,sensor="Package id 0"} 45.5
# HELP pve_sensor_voltage_volts Hardware sensor voltage in Volts
# TYPE pve_sensor_voltage_volts gauge
pve_sensor_voltage_volts{adapter="ISA adapter",chip="nct6798-isa-0290",node=%[1]q,sensor="in0"} 1.104
`, host)

	c := newLocalCollector(t)
	if err := testutil.CollectAndCompare(prometheus.CollectorFunc(c.collectSensorsMetrics), strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

func TestCollectSensorsMalformedJSONEmitsNothing(t *testing.T) {
	orig := sensorsCommand
	t.Cleanup(func() { sensorsCommand = orig })
	sensorsCommand = func() ([]byte, error) { return []byte(`{"coretemp": {"temp1_input": `), nil }

	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectSensorsMetrics(ch) })
	if len(metrics) != 0 {
		t.Fatalf("malformed JSON emitted %d metrics", len(metrics))
	}
}

func TestCollectSensorsCommandFailureEmitsNothing(t *testing.T) {
	orig := sensorsCommand
	t.Cleanup(func() { sensorsCommand = orig })
	sensorsCommand = func() ([]byte, error) { return nil, errors.New("sensors: not found") }

	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectSensorsMetrics(ch) })
	if len(metrics) != 0 {
		t.Fatalf("failed command emitted %d metrics, want none (no fabricated zeros)", len(metrics))
	}
}

func TestProcessSensorPriority(t *testing.T) {
	got := processSensor(map[string]interface{}{
		"temp1_input":    40.0,
		"temp1_max":      90.0, // not a recognised key
		"power1_average": 5.0,
		"power1_input":   9.0,
		"fan1_input":     "not-a-number",
	})
	if got["temp"] != 40 || got["power"] != 9 {
		t.Fatalf("readings = %v", got)
	}
	if _, ok := got["fan"]; ok {
		t.Fatal("non-numeric value must be skipped")
	}
}

// ---- SMART JSON and diskstats ----

const smartFixture = `{
  "hostname": "pve1",
  "timestamp": 0,
  "disks": [
    {"device": "nvme0n1", "model": "Samsung SSD 980", "serial": "S64ANX0R123", "type": "nvme",
     "healthy": 1, "temperature": 41, "power_on_hours": 12345,
     "data_written_bytes": 2.5e12, "available_spare_percent": 100, "percentage_used": 3},
    {"device": "sda", "model": "WDC WD40EFRX", "serial": "WD-ABC", "type": "sata",
     "healthy": 0, "temperature": 0, "power_on_hours": 0}
  ]
}`

// setSmartPaths points the SMART file and the proc mount point (which holds
// diskstats) at fixtures. Pass a non-existent procDir to simulate no /proc.
func setSmartPaths(t testing.TB, smartPath, procDir string) {
	t.Helper()
	overrideString(t, &smartDataPath, smartPath)
	overrideString(t, &procMountPoint, procDir)
}

// writeProcDiskstats returns a proc mount point containing a diskstats file.
func writeProcDiskstats(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "diskstats"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSmartMissingFileIsSilent(t *testing.T) {
	setSmartPaths(t, filepath.Join(t.TempDir(), "absent.json"), filepath.Join(t.TempDir(), "absent"))
	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectSmartMetrics(ch) })
	if len(metrics) != 0 {
		t.Fatalf("missing SMART file emitted %d metrics", len(metrics))
	}
}

func TestSmartStaleFileIsSkipped(t *testing.T) {
	path := writeTestFile(t, "smart.json", smartFixture)
	old := time.Now().Add(-2 * smartDataMaxAge)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	setSmartPaths(t, path, filepath.Join(t.TempDir(), "absent"))
	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectSmartMetrics(ch) })
	if len(metrics) != 0 {
		t.Fatalf("stale SMART file emitted %d metrics", len(metrics))
	}
}

func TestSmartUnreadableFileEmitsNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions; the unreadable-file case cannot be simulated")
	}
	path := writeTestFile(t, "smart.json", smartFixture)
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	setSmartPaths(t, path, filepath.Join(t.TempDir(), "absent"))
	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectSmartMetrics(ch) })
	if len(metrics) != 0 {
		t.Fatalf("unreadable SMART file emitted %d metrics", len(metrics))
	}
}

func TestSmartMalformedJSONEmitsNothing(t *testing.T) {
	path := writeTestFile(t, "smart.json", `{"hostname": "pve1", "disks": [`)
	setSmartPaths(t, path, filepath.Join(t.TempDir(), "absent"))
	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectSmartMetrics(ch) })
	if len(metrics) != 0 {
		t.Fatalf("malformed SMART emitted %d metrics", len(metrics))
	}
}

// TestSmartFixtureMetricsAndOmission compares the exact exposition. The SATA disk
// reports zero temperature and power-on hours; those are real values and are
// exported as 0. It has no NVMe-only fields, so it gets no NVMe series.
func TestSmartFixtureMetricsAndOmission(t *testing.T) {
	setSmartPaths(t, writeTestFile(t, "smart.json", smartFixture), filepath.Join(t.TempDir(), "absent"))
	c := newLocalCollector(t)

	const want = `
# HELP pve_disk_available_spare_percent NVMe available spare percentage
# TYPE pve_disk_available_spare_percent gauge
pve_disk_available_spare_percent{device="nvme0n1",model="Samsung SSD 980",node="pve1",serial="S64ANX0R123",type="nvme"} 100
# HELP pve_disk_data_written_bytes Total data written to disk in bytes (NVMe TBW)
# TYPE pve_disk_data_written_bytes counter
pve_disk_data_written_bytes{device="nvme0n1",model="Samsung SSD 980",node="pve1",serial="S64ANX0R123",type="nvme"} 2.5e+12
# HELP pve_disk_health_status Disk health status (1=healthy, 0=failing)
# TYPE pve_disk_health_status gauge
pve_disk_health_status{device="nvme0n1",model="Samsung SSD 980",node="pve1",serial="S64ANX0R123",type="nvme"} 1
pve_disk_health_status{device="sda",model="WDC WD40EFRX",node="pve1",serial="WD-ABC",type="sata"} 0
# HELP pve_disk_percentage_used NVMe percentage of life used
# TYPE pve_disk_percentage_used gauge
pve_disk_percentage_used{device="nvme0n1",model="Samsung SSD 980",node="pve1",serial="S64ANX0R123",type="nvme"} 3
# HELP pve_disk_power_on_hours Disk power on hours
# TYPE pve_disk_power_on_hours gauge
pve_disk_power_on_hours{device="nvme0n1",model="Samsung SSD 980",node="pve1",serial="S64ANX0R123",type="nvme"} 12345
pve_disk_power_on_hours{device="sda",model="WDC WD40EFRX",node="pve1",serial="WD-ABC",type="sata"} 0
# HELP pve_disk_temperature_celsius Disk temperature in Celsius
# TYPE pve_disk_temperature_celsius gauge
pve_disk_temperature_celsius{device="nvme0n1",model="Samsung SSD 980",node="pve1",serial="S64ANX0R123",type="nvme"} 41
pve_disk_temperature_celsius{device="sda",model="WDC WD40EFRX",node="pve1",serial="WD-ABC",type="sata"} 0
`
	if err := testutil.CollectAndCompare(prometheus.CollectorFunc(c.collectSmartMetrics), strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

// TestSmartScriptExpositionFromRealCollector runs the shipped
// pve-smart-collector.sh under bash, with stub lsblk, hostname and smartctl, and
// reads the smart.json it writes with the real collector. The copy differs from
// the shipped script only in its output directory and smartctl path. A missing
// bash, python3 or flock fails the test: the script then writes no smart.json, or
// writes one without disks, and the exact comparison fails.
func TestSmartScriptExpositionFromRealCollector(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	fixtureDir := filepath.Join(dir, "smartctl-fixtures")
	outDir := filepath.Join(dir, "pve-exporter")
	for _, d := range []string{binDir, fixtureDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	stub := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub(filepath.Join(binDir, "lsblk"), "#!/bin/sh\nprintf 'nvme0n1 disk\\nnvme1n1 disk\\nsda disk\\nsdb disk\\n'\n")
	stub(filepath.Join(binDir, "hostname"), "#!/bin/sh\necho pve1\n")
	smartctl := filepath.Join(binDir, "smartctl")
	// The device is the last argument (-j -a /dev/<disk>). A device without a
	// fixture makes cat fail, which the script treats as no output for that disk.
	stub(smartctl, "#!/bin/bash\ncat \""+fixtureDir+"/$(basename -- \"${@: -1}\").json\"\n")

	fixtures := map[string]string{
		// NVMe with no health log and no smart_status: no series at all.
		"nvme0n1": `{"model_name": "Samsung SSD 980", "serial_number": "NVME0-SN", "device": {"protocol": "NVMe"}}`,
		// NVMe with a health log: available spare and percentage used are real zeros,
		// and smart_status reports failing.
		"nvme1n1": `{"model_name": "Kingston KC3000", "serial_number": "NVME1-SN", "device": {"protocol": "NVMe"},
			"smart_status": {"passed": false},
			"nvme_smart_health_information_log": {"temperature": 35, "power_on_hours": 100,
				"percentage_used": 0, "available_spare": 0, "data_units_written": 1000}}`,
		// SATA without smart_status: no health series. Temperature and power-on time
		// come from their own fields.
		"sda": `{"model_name": "WDC WD40EFRX", "serial_number": "WD-SDA", "device": {"protocol": "ATA"},
			"temperature": {"current": 33}, "power_on_time": {"hours": 4000}}`,
		// SATA with passing smart_status and zero power-on hours. ATA attribute 194 with
		// raw 0 is not a temperature, so there is no temperature series.
		"sdb": `{"model_name": "WDC WD40EFRX", "serial_number": "WD-SDB", "device": {"protocol": "ATA"},
			"smart_status": {"passed": true}, "power_on_time": {"hours": 0},
			"ata_smart_attributes": {"table": [{"id": 194, "name": "Temperature_Celsius", "raw": {"value": 0}}]}}`,
	}
	for name, body := range fixtures {
		if err := os.WriteFile(filepath.Join(fixtureDir, name+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	shipped, err := os.ReadFile("../scripts/pve-smart-collector.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(shipped)
	for _, path := range []string{"/var/lib/pve-exporter", "/usr/sbin/smartctl"} {
		if !strings.Contains(script, path) {
			t.Fatalf("%s not found in pve-smart-collector.sh; update this test", path)
		}
	}
	script = strings.ReplaceAll(script, "/var/lib/pve-exporter", outDir)
	script = strings.ReplaceAll(script, "/usr/sbin/smartctl", smartctl)
	scriptPath := filepath.Join(dir, "pve-smart-collector.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("bash", scriptPath)
	cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("pve-smart-collector.sh failed: %v\n%s", err, out)
	}

	setSmartPaths(t, filepath.Join(outDir, "smart.json"), filepath.Join(dir, "absent"))
	c := newLocalCollector(t)
	const want = `
# HELP pve_disk_available_spare_percent NVMe available spare percentage
# TYPE pve_disk_available_spare_percent gauge
pve_disk_available_spare_percent{device="nvme1n1",model="Kingston KC3000",node="pve1",serial="NVME1-SN",type="nvme"} 0
# HELP pve_disk_data_written_bytes Total data written to disk in bytes (NVMe TBW)
# TYPE pve_disk_data_written_bytes counter
pve_disk_data_written_bytes{device="nvme1n1",model="Kingston KC3000",node="pve1",serial="NVME1-SN",type="nvme"} 5.12e+08
# HELP pve_disk_health_status Disk health status (1=healthy, 0=failing)
# TYPE pve_disk_health_status gauge
pve_disk_health_status{device="nvme1n1",model="Kingston KC3000",node="pve1",serial="NVME1-SN",type="nvme"} 0
pve_disk_health_status{device="sdb",model="WDC WD40EFRX",node="pve1",serial="WD-SDB",type="sata"} 1
# HELP pve_disk_percentage_used NVMe percentage of life used
# TYPE pve_disk_percentage_used gauge
pve_disk_percentage_used{device="nvme1n1",model="Kingston KC3000",node="pve1",serial="NVME1-SN",type="nvme"} 0
# HELP pve_disk_power_on_hours Disk power on hours
# TYPE pve_disk_power_on_hours gauge
pve_disk_power_on_hours{device="nvme1n1",model="Kingston KC3000",node="pve1",serial="NVME1-SN",type="nvme"} 100
pve_disk_power_on_hours{device="sda",model="WDC WD40EFRX",node="pve1",serial="WD-SDA",type="sata"} 4000
pve_disk_power_on_hours{device="sdb",model="WDC WD40EFRX",node="pve1",serial="WD-SDB",type="sata"} 0
# HELP pve_disk_temperature_celsius Disk temperature in Celsius
# TYPE pve_disk_temperature_celsius gauge
pve_disk_temperature_celsius{device="nvme1n1",model="Kingston KC3000",node="pve1",serial="NVME1-SN",type="nvme"} 35
pve_disk_temperature_celsius{device="sda",model="WDC WD40EFRX",node="pve1",serial="WD-SDA",type="sata"} 33
`
	if err := testutil.CollectAndCompare(prometheus.CollectorFunc(c.collectSmartMetrics), strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

// sdb has only 6 fields (<14) and is omitted; sdc is an all-zero whole disk
// (14 fields, pre-4.18 layout); sdd is a 20-field (5.5+) line.
const diskstatsFixture = `   8       0 sda 1000 0 2048 300 500 0 4096 700 0 900 1000
   8       1 sda1 10 0 20 3 5 0 40 7 0 9 10
 259       0 nvme0n1 200 0 4096 50 100 0 8192 70 0 120 150
   7       0 loop0 1 0 8 0 0 0 0 0 0 0 0
 252       0 dm-0 1 0 8 0 0 0 0 0 0 0 0
   8      16 sdb 1 2 3
   8      32 sdc 0 0 0 0 0 0 0 0 0 0 0
   8      48 sdd 5 0 16 4 2 0 8 3 0 6 7 0 0 0 0 0 0
`

// diskstatsMalformedFixture has a valid sda line followed by a non-numeric counter.
const diskstatsMalformedFixture = `   8       0 sda 1000 0 2048 300 500 0 4096 700 0 900 1000
   8      16 sdb 1 x 3 4 5 6 7 8 9 10 11 12 13 14
`

// TestDiskIOFromDiskstatsFixture compares the exact exposition of the diskstats
// fixture. Partitions (sda1), loop and dm devices, and the short sdb line are
// absent. The all-zero sdc whole disk still emits observed zeros.
func TestDiskIOFromDiskstatsFixture(t *testing.T) {
	setSmartPaths(t, filepath.Join(t.TempDir(), "absent.json"), writeProcDiskstats(t, diskstatsFixture))
	c := newLocalCollector(t)
	host := getHostname()

	// sda: 2048 sectors read and 4096 written at 512 bytes; io time 900 ms -> 0.9 s.
	// sdc: all-zero counters, emitted as observed zeros.
	// sdd: 20-field line: 16 sectors read, 8 written, 6 ms io time -> 0.006 s.
	// nvme0n1: 4096 sectors read.
	want := fmt.Sprintf(`
# HELP pve_disk_io_time_seconds_total Total time spent doing I/O operations
# TYPE pve_disk_io_time_seconds_total counter
pve_disk_io_time_seconds_total{device="sda",node=%[1]q} 0.9
pve_disk_io_time_seconds_total{device="sdc",node=%[1]q} 0
pve_disk_io_time_seconds_total{device="sdd",node=%[1]q} 0.006
pve_disk_io_time_seconds_total{device="nvme0n1",node=%[1]q} 0.12
# HELP pve_disk_read_bytes_total Total bytes read from disk
# TYPE pve_disk_read_bytes_total counter
pve_disk_read_bytes_total{device="sda",node=%[1]q} 1.048576e+06
pve_disk_read_bytes_total{device="sdc",node=%[1]q} 0
pve_disk_read_bytes_total{device="sdd",node=%[1]q} 8192
pve_disk_read_bytes_total{device="nvme0n1",node=%[1]q} 2.097152e+06
# HELP pve_disk_reads_completed_total Total read operations completed
# TYPE pve_disk_reads_completed_total counter
pve_disk_reads_completed_total{device="sda",node=%[1]q} 1000
pve_disk_reads_completed_total{device="sdc",node=%[1]q} 0
pve_disk_reads_completed_total{device="sdd",node=%[1]q} 5
pve_disk_reads_completed_total{device="nvme0n1",node=%[1]q} 200
# HELP pve_disk_write_bytes_total Total bytes written to disk
# TYPE pve_disk_write_bytes_total counter
pve_disk_write_bytes_total{device="sda",node=%[1]q} 2.097152e+06
pve_disk_write_bytes_total{device="sdc",node=%[1]q} 0
pve_disk_write_bytes_total{device="sdd",node=%[1]q} 4096
pve_disk_write_bytes_total{device="nvme0n1",node=%[1]q} 4.194304e+06
# HELP pve_disk_writes_completed_total Total write operations completed
# TYPE pve_disk_writes_completed_total counter
pve_disk_writes_completed_total{device="sda",node=%[1]q} 500
pve_disk_writes_completed_total{device="sdc",node=%[1]q} 0
pve_disk_writes_completed_total{device="sdd",node=%[1]q} 2
pve_disk_writes_completed_total{device="nvme0n1",node=%[1]q} 100
`, host)
	if err := testutil.CollectAndCompare(prometheus.CollectorFunc(func(ch chan<- prometheus.Metric) {
		c.collectDiskIOMetrics(ch, host)
	}), strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

// A non-numeric counter makes procfs fail the whole file; no disk I/O series
// may be emitted, not even the valid sda line before it (no partial set, no
// fabricated zeros).
func TestDiskIOMalformedDiskstatsEmitsNothing(t *testing.T) {
	setSmartPaths(t, filepath.Join(t.TempDir(), "absent.json"), writeProcDiskstats(t, diskstatsMalformedFixture))
	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectDiskIOMetrics(ch, "pve1") })
	if len(metrics) != 0 {
		t.Fatalf("malformed diskstats emitted %d metrics, want none", len(metrics))
	}
}

func TestDiskIOMissingDiskstatsEmitsNothing(t *testing.T) {
	setSmartPaths(t, filepath.Join(t.TempDir(), "absent.json"), filepath.Join(t.TempDir(), "absent"))
	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectDiskIOMetrics(ch, "pve1") })
	if len(metrics) != 0 {
		t.Fatalf("missing diskstats emitted %d metrics", len(metrics))
	}
}

// TestCollectDiskMetricsCombinesSources checks both families from the combined
// disk collector: SMART health for nvme0n1 and sda, and diskstats for sda.
func TestCollectDiskMetricsCombinesSources(t *testing.T) {
	setSmartPaths(t, writeTestFile(t, "smart.json", smartFixture), writeProcDiskstats(t, diskstatsFixture))
	c := newLocalCollector(t)
	host := getHostname()

	want := fmt.Sprintf(`
# HELP pve_disk_health_status Disk health status (1=healthy, 0=failing)
# TYPE pve_disk_health_status gauge
pve_disk_health_status{device="nvme0n1",model="Samsung SSD 980",node="pve1",serial="S64ANX0R123",type="nvme"} 1
pve_disk_health_status{device="sda",model="WDC WD40EFRX",node="pve1",serial="WD-ABC",type="sata"} 0
# HELP pve_disk_read_bytes_total Total bytes read from disk
# TYPE pve_disk_read_bytes_total counter
pve_disk_read_bytes_total{device="sda",node=%[1]q} 1.048576e+06
pve_disk_read_bytes_total{device="sdc",node=%[1]q} 0
pve_disk_read_bytes_total{device="sdd",node=%[1]q} 8192
pve_disk_read_bytes_total{device="nvme0n1",node=%[1]q} 2.097152e+06
`, host)
	if err := testutil.CollectAndCompare(prometheus.CollectorFunc(c.collectDiskMetrics), strings.NewReader(want),
		"pve_disk_health_status", "pve_disk_read_bytes_total"); err != nil {
		t.Fatal(err)
	}
}

// ---- ZFS ARC ----

const arcstatsFixture = `13 1 0x01 91 4368 3898528 1426006524
name                            type data
hits                            4    12000
misses                          4    3000
size                            4    8589934592
c_min                           4    1073741824
c_max                           4    17179869184
c                               4    9663676416
l2_hits                         4    500
l2_misses                       4    250
l2_size                         4    2147483648
l2_hdr_size                     4    41943040
memory_throttle_count           4    0
`

// TestZFSARCFromFixture compares the exact exposition of the arcstats fixture.
// Unrecognised kstat rows (memory_throttle_count) are ignored. The hit ratio is
// hits / (hits + misses) * 100 = 12000 / 15000 * 100 = 80.
func TestZFSARCFromFixture(t *testing.T) {
	overrideString(t, &arcStatsPath, writeTestFile(t, "arcstats", arcstatsFixture))
	c := newLocalCollector(t)
	host := getHostname()

	want := fmt.Sprintf(`
# HELP pve_zfs_arc_min_size_bytes ZFS ARC minimum size in bytes
# TYPE pve_zfs_arc_min_size_bytes gauge
pve_zfs_arc_min_size_bytes{node=%[1]q} 1.073741824e+09
# HELP pve_zfs_arc_hit_ratio_percent ZFS ARC hit ratio in percent (0-100)
# TYPE pve_zfs_arc_hit_ratio_percent gauge
pve_zfs_arc_hit_ratio_percent{node=%[1]q} 80
# HELP pve_zfs_arc_hits_total ZFS ARC hits total
# TYPE pve_zfs_arc_hits_total counter
pve_zfs_arc_hits_total{node=%[1]q} 12000
# HELP pve_zfs_arc_l2_header_size_bytes ZFS L2ARC header size in bytes
# TYPE pve_zfs_arc_l2_header_size_bytes gauge
pve_zfs_arc_l2_header_size_bytes{node=%[1]q} 4.194304e+07
# HELP pve_zfs_arc_l2_hits_total ZFS L2ARC hits total
# TYPE pve_zfs_arc_l2_hits_total counter
pve_zfs_arc_l2_hits_total{node=%[1]q} 500
# HELP pve_zfs_arc_l2_misses_total ZFS L2ARC misses total
# TYPE pve_zfs_arc_l2_misses_total counter
pve_zfs_arc_l2_misses_total{node=%[1]q} 250
# HELP pve_zfs_arc_l2_size_bytes ZFS L2ARC size in bytes
# TYPE pve_zfs_arc_l2_size_bytes gauge
pve_zfs_arc_l2_size_bytes{node=%[1]q} 2.147483648e+09
# HELP pve_zfs_arc_max_size_bytes ZFS ARC maximum size in bytes
# TYPE pve_zfs_arc_max_size_bytes gauge
pve_zfs_arc_max_size_bytes{node=%[1]q} 1.7179869184e+10
# HELP pve_zfs_arc_misses_total ZFS ARC misses total
# TYPE pve_zfs_arc_misses_total counter
pve_zfs_arc_misses_total{node=%[1]q} 3000
# HELP pve_zfs_arc_size_bytes ZFS ARC size in bytes
# TYPE pve_zfs_arc_size_bytes gauge
pve_zfs_arc_size_bytes{node=%[1]q} 8.589934592e+09
# HELP pve_zfs_arc_target_size_bytes ZFS ARC target size (c) in bytes
# TYPE pve_zfs_arc_target_size_bytes gauge
pve_zfs_arc_target_size_bytes{node=%[1]q} 9.663676416e+09
`, host)
	if err := testutil.CollectAndCompare(prometheus.CollectorFunc(c.collectZFSARCMetrics), strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}

func TestZFSARCMissingFileEmitsNothing(t *testing.T) {
	overrideString(t, &arcStatsPath, filepath.Join(t.TempDir(), "absent"))
	c := newLocalCollector(t)
	metrics := collectMetrics(func(ch chan<- prometheus.Metric) { c.collectZFSARCMetrics(ch) })
	if len(metrics) != 0 {
		t.Fatalf("missing arcstats emitted %d metrics", len(metrics))
	}
}

// TestZFSARCNoAccessesOmitsHitRatio: with zero hits and misses the ratio is
// undefined, so only the size series may be exported and no hit ratio appears.
func TestZFSARCNoAccessesOmitsHitRatio(t *testing.T) {
	overrideString(t, &arcStatsPath, writeTestFile(t, "arcstats", "hits 4 0\nmisses 4 0\nsize 4 1024\n"))
	c := newLocalCollector(t)
	host := getHostname()

	want := fmt.Sprintf(`
# HELP pve_zfs_arc_hits_total ZFS ARC hits total
# TYPE pve_zfs_arc_hits_total counter
pve_zfs_arc_hits_total{node=%[1]q} 0
# HELP pve_zfs_arc_misses_total ZFS ARC misses total
# TYPE pve_zfs_arc_misses_total counter
pve_zfs_arc_misses_total{node=%[1]q} 0
# HELP pve_zfs_arc_size_bytes ZFS ARC size in bytes
# TYPE pve_zfs_arc_size_bytes gauge
pve_zfs_arc_size_bytes{node=%[1]q} 1024
`, host)
	if err := testutil.CollectAndCompare(prometheus.CollectorFunc(c.collectZFSARCMetrics), strings.NewReader(want)); err != nil {
		t.Fatal(err)
	}
}
