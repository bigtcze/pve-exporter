package collector

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// goldenScrapePath holds the expected exposition of a complete fixture-backed
// scrape, excluding nondeterministic families (see nondeterministicFamilies).
const goldenScrapePath = "testdata/complete_scrape.prom"

// updateGoldenEnv, when set to "1", rewrites goldenScrapePath from the current
// output instead of comparing against it. Review the diff before committing.
const updateGoldenEnv = "PVE_UPDATE_GOLDEN"

// nondeterministicFamilies are gathered and asserted for presence and sanity
// only: certificate expiry and scrape duration depend on wall-clock time, and
// build_info carries the Go toolchain version.
var nondeterministicFamilies = []string{
	"pve_certificate_expiry_seconds",
	"pve_exporter_scrape_duration_seconds",
	"pve_exporter_build_info",
}

// localFamilies are local-host families whose labels depend on the runtime
// hostname or on local-source fixtures. They are linted and gathered like every
// other family but are left out of the golden comparison; their exact
// exposition is asserted in local_sources_test.go.
var localFamilies = []string{
	"pve_disk_data_written_bytes",
	"pve_disk_health_status",
	"pve_disk_available_spare_percent",
	"pve_disk_percentage_used",
	"pve_disk_power_on_hours",
	"pve_disk_temperature_celsius",
	"pve_disk_io_time_seconds_total",
	"pve_disk_read_bytes_total",
	"pve_disk_reads_completed_total",
	"pve_disk_write_bytes_total",
	"pve_disk_writes_completed_total",
	"pve_sensor_fan_rpm",
	"pve_sensor_power_watts",
	"pve_sensor_temperature_celsius",
	"pve_sensor_voltage_volts",
	"pve_zfs_arc_hit_ratio_percent",
	"pve_zfs_arc_hits_total",
	"pve_zfs_arc_l2_hits_total",
	"pve_zfs_arc_l2_header_size_bytes",
	"pve_zfs_arc_l2_misses_total",
	"pve_zfs_arc_l2_size_bytes",
	"pve_zfs_arc_max_size_bytes",
	"pve_zfs_arc_min_size_bytes",
	"pve_zfs_arc_misses_total",
	"pve_zfs_arc_size_bytes",
	"pve_zfs_arc_target_size_bytes",
}

// lintFinding identifies one promlint problem by metric and text.
type lintFinding struct {
	metric string
	text   string
}

// legacyLintExceptions are the only promlint findings accepted on the complete
// scrape. Each published name is kept because renaming breaks dashboards and
// alert rules (.agents/METRICS_CONTRACT.md); any other finding fails the test.
var legacyLintExceptions = map[lintFinding]string{
	{"pve_cluster_nodes_total", `non-counter metrics should not have "_total" suffix`}:              "published gauge; renaming would break existing dashboards and alerts",
	{"pve_ha_resources_total", `non-counter metrics should not have "_total" suffix`}:               "published gauge; renaming would break existing dashboards and alerts",
	{"pve_node_cpus_total", `non-counter metrics should not have "_total" suffix`}:                  "published gauge; renaming would break existing dashboards and alerts",
	{"pve_node_vm_count", `non-histogram and non-summary metrics should not have "_count" suffix`}:  "published gauge; renaming would break existing dashboards and alerts",
	{"pve_node_lxc_count", `non-histogram and non-summary metrics should not have "_count" suffix`}: "published gauge; renaming would break existing dashboards and alerts",
	{"pve_disk_data_written_bytes", `counter metrics should have "_total" suffix`}:                  "published NVMe TBW counter; renaming would break existing dashboards and alerts",
	{"pve_disk_power_on_hours", `use base unit "seconds" instead of "hours"`}:                       "published gauge in hours; changing the unit would silently change its values",
}

// newCompleteScrapeRegistry registers the fixture-backed collector, with the local
// hardware fixtures from local_sources_test.go enabled, in a pedantic registry.
// Gathering and linting therefore cover every published family. Local series carry
// the runtime hostname, so the golden comparison excludes localFamilies.
func newCompleteScrapeRegistry(t *testing.T) *prometheus.Registry {
	t.Helper()
	server := newTestServer(t)
	t.Cleanup(server.Close)
	c := newTestCollector(t, server)

	setSmartPaths(t, writeTestFile(t, "smart.json", smartFixture), writeProcDiskstats(t, diskstatsFixture))
	overrideString(t, &arcStatsPath, writeTestFile(t, "arcstats", arcstatsFixture))
	origSensors := sensorsCommand
	sensorsCommand = func() ([]byte, error) { return []byte(sensorsFixture), nil }
	t.Cleanup(func() { sensorsCommand = origSensors })

	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	return reg
}

func encodeMetricFamilies(t *testing.T, mfs []*dto.MetricFamily) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain).WithEscapingScheme(model.NoEscaping))
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			t.Fatalf("encode %s: %v", mf.GetName(), err)
		}
	}
	return buf.Bytes()
}

func familyNames(mfs []*dto.MetricFamily) []string {
	names := make([]string, 0, len(mfs))
	for _, mf := range mfs {
		names = append(names, mf.GetName())
	}
	slices.Sort(names)
	return names
}

func familyNamed(t *testing.T, mfs []*dto.MetricFamily, name string) *dto.MetricFamily {
	t.Helper()
	for _, mf := range mfs {
		if mf.GetName() == name {
			return mf
		}
	}
	t.Fatalf("metric family %s missing", name)
	return nil
}

func metricLabel(m *dto.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

func TestCompleteScrapeGoldenContract(t *testing.T) {
	reg := newCompleteScrapeRegistry(t)

	before := time.Now().Unix()
	mfs, err := reg.Gather()
	after := time.Now().Unix()
	if err != nil {
		t.Fatalf("gather failed: %v", err)
	}

	var deterministic []*dto.MetricFamily
	for _, mf := range mfs {
		if !slices.Contains(nondeterministicFamilies, mf.GetName()) && !slices.Contains(localFamilies, mf.GetName()) {
			deterministic = append(deterministic, mf)
		}
	}

	if os.Getenv(updateGoldenEnv) == "1" {
		if err := os.WriteFile(goldenScrapePath, encodeMetricFamilies(t, deterministic), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Skipf("golden file rewritten at %s; rerun without %s=1 to compare", goldenScrapePath, updateGoldenEnv)
	}

	golden, err := os.ReadFile(goldenScrapePath)
	if err != nil {
		t.Fatalf("read golden scrape: %v", err)
	}
	parser := expfmt.NewTextParser(model.UTF8Validation)
	goldenParsed, err := parser.TextToMetricFamilies(bytes.NewReader(golden))
	if err != nil {
		t.Fatalf("parse golden scrape: %v", err)
	}
	goldenNames := make([]string, 0, len(goldenParsed))
	for name := range goldenParsed {
		goldenNames = append(goldenNames, name)
	}
	slices.Sort(goldenNames)

	// The exact family set: a missing or extra family fails here, independent of
	// series values.
	wantNames := append(slices.Clone(goldenNames), nondeterministicFamilies...)
	wantNames = append(wantNames, localFamilies...)
	slices.Sort(wantNames)
	if got := familyNames(mfs); !slices.Equal(got, wantNames) {
		t.Fatalf("gathered families differ from golden set\ngot:  %s\nwant: %s",
			strings.Join(got, " "), strings.Join(wantNames, " "))
	}

	// Exact HELP, TYPE, label sets and values for every deterministic family.
	if err := testutil.GatherAndCompare(reg, bytes.NewReader(golden), goldenNames...); err != nil {
		t.Fatalf("complete scrape differs from %s:\n%v", goldenScrapePath, err)
	}

	assertNondeterministicFamilies(t, mfs, before, after)
}

func assertNondeterministicFamilies(t *testing.T, mfs []*dto.MetricFamily, before, after int64) {
	t.Helper()

	// certificates.json notafter=1740000000; expiry is notafter minus the time of
	// the scrape, so it must fall within the scrape window.
	cert := familyNamed(t, mfs, "pve_certificate_expiry_seconds")
	if len(cert.Metric) != 1 || metricLabel(cert.Metric[0], "node") != "pve1" {
		t.Fatalf("certificate expiry series = %v, want one node=pve1 series", cert.Metric)
	}
	const notAfter = 1740000000
	if got, lo, hi := cert.Metric[0].GetGauge().GetValue(), float64(notAfter-after), float64(notAfter-before); got < lo || got > hi {
		t.Errorf("certificate expiry = %v, want within [%v, %v]", got, lo, hi)
	}

	duration := familyNamed(t, mfs, "pve_exporter_scrape_duration_seconds")
	if len(duration.Metric) != 1 || duration.Metric[0].GetGauge().GetValue() < 0 {
		t.Errorf("scrape duration = %v, want one non-negative series", duration.Metric)
	}

	info := familyNamed(t, mfs, "pve_exporter_build_info")
	if len(info.Metric) != 1 || info.Metric[0].GetGauge().GetValue() != 1 {
		t.Fatalf("build_info = %v, want one series with value 1", info.Metric)
	}
	for _, label := range []string{"version", "commit", "goversion"} {
		if metricLabel(info.Metric[0], label) == "" {
			t.Errorf("build_info missing %s label", label)
		}
	}
}

func TestCompleteScrapeLintFindings(t *testing.T) {
	reg := newCompleteScrapeRegistry(t)
	problems, err := testutil.GatherAndLint(reg)
	if err != nil {
		t.Fatalf("lint failed: %v", err)
	}

	seen := make(map[lintFinding]bool)
	for _, p := range problems {
		key := lintFinding{p.Metric, p.Text}
		if _, ok := legacyLintExceptions[key]; !ok {
			t.Errorf("unexpected lint finding: %s: %s", p.Metric, p.Text)
			continue
		}
		seen[key] = true
	}
	// A stale exception (finding fixed or renamed) must be removed explicitly.
	for key := range legacyLintExceptions {
		if !seen[key] {
			t.Errorf("legacy lint exception no longer reported, remove it: %s: %s", key.metric, key.text)
		}
	}
}
