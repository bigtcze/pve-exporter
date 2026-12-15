package collector

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/promql/parser"
)

// dashboardPath is the Grafana dashboard shipped with the exporter.
const dashboardPath = "../grafana/pve-exporter.json"

// derivedLabels are attached by Prometheus to every series of a scrape target, not
// by the exporter, so selectors and legends may use them on any family.
var derivedLabels = []string{"instance", "job"}

// grafanaValues are the deterministic values substituted for Grafana variables and
// macros: pve1 is the fixture node and the range macros use a fixed 5m window.
// Any other reference is left in place and fails the check.
var grafanaValues = map[string]string{
	"node":            "pve1",
	"__range":         "5m",
	"__interval":      "5m",
	"__rate_interval": "5m",
}

// grafanaRef matches $name and ${name}. Grafana interpolates these before a query
// reaches Prometheus, so they are not PromQL.
var grafanaRef = regexp.MustCompile(`\$\{\w+\}|\$\w+`)

// legendRef matches the {{label}} references of a Grafana legendFormat.
var legendRef = regexp.MustCompile(`\{\{\s*(\w+)\s*\}\}`)

// labelValuesQuery matches the only supported Grafana variable query. Grafana
// evaluates it itself, so it is checked as metric and label rather than parsed.
var labelValuesQuery = regexp.MustCompile(`^label_values\(\s*(\w+)\s*,\s*(\w+)\s*\)$`)

type grafanaDashboard struct {
	Panels     []dashboardPanel `json:"panels"`
	Templating struct {
		List []grafanaVariable `json:"list"`
	} `json:"templating"`
}

type dashboardPanel struct {
	Title   string            `json:"title"`
	Targets []dashboardTarget `json:"targets"`
	Panels  []dashboardPanel  `json:"panels"`
}

type dashboardTarget struct {
	RefID        string `json:"refId"`
	Expr         string `json:"expr"`
	LegendFormat string `json:"legendFormat"`
}

type grafanaVariable struct {
	Name  string          `json:"name"`
	Type  string          `json:"type"`
	Query json.RawMessage `json:"query"`
}

// queryText returns a query variable's query. Grafana stores it either as a string
// or as an object with a "query" field.
func (v grafanaVariable) queryText() (string, error) {
	var s string
	if json.Unmarshal(v.Query, &s) == nil {
		return s, nil
	}
	var obj struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(v.Query, &obj); err != nil || obj.Query == "" {
		return "", fmt.Errorf("variable $%s: unsupported query %s", v.Name, v.Query)
	}
	return obj.Query, nil
}

// forEachTarget calls fn for every target, including those of panels nested in rows.
func forEachTarget(panels []dashboardPanel, fn func(panel string, target dashboardTarget)) {
	for _, p := range panels {
		for _, t := range p.Targets {
			fn(p.Title, t)
		}
		forEachTarget(p.Panels, fn)
	}
}

// completeScrapeLabels maps every family of the fixture-backed scrape to the label
// keys of its series. It is the authoritative source for this check, so no metric
// catalog is maintained by hand. Optional and hardware-dependent families (see
// localFamilies) are included because the fixtures produce them.
func completeScrapeLabels(t *testing.T) map[string]map[string]bool {
	t.Helper()
	mfs, err := newCompleteScrapeRegistry(t).Gather()
	if err != nil {
		t.Fatalf("gather complete scrape: %v", err)
	}
	families := make(map[string]map[string]bool, len(mfs))
	for _, mf := range mfs {
		seriesLabels := make(map[string]bool)
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				seriesLabels[l.GetName()] = true
			}
		}
		families[mf.GetName()] = seriesLabels
	}
	return families
}

// substituteGrafanaRefs replaces known Grafana variables and macros with their
// deterministic values. Any remaining "$" is an unresolved reference.
func substituteGrafanaRefs(expr string) (string, error) {
	out := grafanaRef.ReplaceAllStringFunc(expr, func(ref string) string {
		if v, ok := grafanaValues[strings.Trim(ref, "${}")]; ok {
			return v
		}
		return ref
	})
	if strings.Contains(out, "$") {
		return "", fmt.Errorf("unresolved Grafana variable in %q", expr)
	}
	return out, nil
}

// checkSelector checks one vector selector: its metric must be a known family, and
// its matchers must use that family's labels or derived labels. The family's labels
// are added to referenced, which legend references are checked against.
func checkSelector(vs *parser.VectorSelector, families map[string]map[string]bool, referenced map[string]bool) error {
	if vs.Name == "" {
		return fmt.Errorf("selector without a metric name is not supported")
	}
	// Non-pve metrics (external or built-in, such as up) are deliberately rejected: the dashboard uses none.
	familyLabels, known := families[vs.Name]
	if !known {
		return fmt.Errorf("unknown metric %s: not in the fixture-backed scrape", vs.Name)
	}
	for l := range familyLabels {
		referenced[l] = true
	}
	for _, m := range vs.LabelMatchers {
		// The parser also stores the metric name as a __name__ matcher; it is checked above.
		if m.Name == model.MetricNameLabel {
			continue
		}
		if !familyLabels[m.Name] && !slices.Contains(derivedLabels, m.Name) {
			return fmt.Errorf("metric %s has no label %s", vs.Name, m.Name)
		}
	}
	return nil
}

// checkTarget validates one dashboard target: the expr, after Grafana substitution,
// must parse as PromQL and every vector selector must pass checkSelector; each
// legendFormat reference must be a label of a selected family or a derived label.
// This is a syntax and name/label contract check. It does not evaluate the query or
// prove that the panel shows data at runtime.
func checkTarget(expr, legendFormat string, families map[string]map[string]bool) error {
	promql, err := substituteGrafanaRefs(expr)
	if err != nil {
		return err
	}
	parsed, err := parser.NewParser(parser.Options{}).ParseExpr(promql)
	if err != nil {
		return fmt.Errorf("invalid PromQL %q: %w", promql, err)
	}

	referenced := make(map[string]bool)
	var selectorErr error
	parser.Inspect(parsed, func(node parser.Node, _ []parser.Node) error {
		if vs, ok := node.(*parser.VectorSelector); ok && selectorErr == nil {
			selectorErr = checkSelector(vs, families, referenced)
		}
		return nil
	})
	if selectorErr != nil {
		return selectorErr
	}

	for _, m := range legendRef.FindAllStringSubmatch(legendFormat, -1) {
		if !referenced[m[1]] && !slices.Contains(derivedLabels, m[1]) {
			return fmt.Errorf("legend %q references label %s, which %q does not provide", legendFormat, m[1], promql)
		}
	}
	return nil
}

// checkVariableQuery validates a Grafana query variable of the form
// label_values(<metric>, <label>) against the families.
func checkVariableQuery(query string, families map[string]map[string]bool) error {
	m := labelValuesQuery.FindStringSubmatch(query)
	if m == nil {
		return fmt.Errorf("unsupported variable query %q: want label_values(<metric>, <label>)", query)
	}
	familyLabels, known := families[m[1]]
	if !known {
		return fmt.Errorf("variable query %q: unknown metric %s", query, m[1])
	}
	if !familyLabels[m[2]] && !slices.Contains(derivedLabels, m[2]) {
		return fmt.Errorf("variable query %q: metric %s has no label %s", query, m[1], m[2])
	}
	return nil
}

// TestGrafanaDashboardContract checks the shipped dashboard against the fixture-backed
// exposition. The JSON must decode and contain panels, every target (including those in
// nested rows) must pass checkTarget, and every query variable must pass checkVariableQuery.
// This proves names, labels and syntax agree with the exporter, not runtime correctness.
func TestGrafanaDashboardContract(t *testing.T) {
	families := completeScrapeLabels(t)

	raw, err := os.ReadFile(dashboardPath)
	if err != nil {
		t.Fatal(err)
	}
	var dash grafanaDashboard
	if err := json.Unmarshal(raw, &dash); err != nil {
		t.Fatalf("dashboard is not importable JSON: %v", err)
	}
	if len(dash.Panels) == 0 {
		t.Fatal("dashboard has no panels")
	}

	for _, v := range dash.Templating.List {
		if v.Type != "query" {
			continue
		}
		query, err := v.queryText()
		if err != nil {
			t.Error(err)
			continue
		}
		if err := checkVariableQuery(query, families); err != nil {
			t.Errorf("variable $%s: %v", v.Name, err)
		}
	}

	targets := 0
	forEachTarget(dash.Panels, func(panel string, tg dashboardTarget) {
		targets++
		if tg.Expr == "" {
			t.Errorf("panel %q target %s has no expr", panel, tg.RefID)
			return
		}
		if err := checkTarget(tg.Expr, tg.LegendFormat, families); err != nil {
			t.Errorf("panel %q target %s: %v", panel, tg.RefID, err)
		}
	})
	if targets == 0 {
		t.Fatal("dashboard has no targets")
	}
}

// TestGrafanaContractRejectsBadReferences runs checkTarget and checkVariableQuery on
// inline inputs. Each rejected case must fail with the expected reason, so a wrong
// rejection cannot pass; valid cases prove that derived labels and macros are accepted.
func TestGrafanaContractRejectsBadReferences(t *testing.T) {
	families := completeScrapeLabels(t)

	tests := []struct {
		name    string
		expr    string
		legend  string
		wantErr string // substring of the expected error; empty means valid
	}{
		{name: "valid selector, macro and legend", expr: `rate(pve_vm_network_in_bytes_total{node=~"$node"}[$__range])`, legend: "{{name}} In"},
		{name: "derived job label", expr: `pve_node_up{job="proxmox"}`},
		{name: "derived instance legend", expr: `pve_node_up`, legend: "{{instance}}"},
		{name: "unknown pve metric", expr: `pve_node_nonexistent`, wantErr: "unknown metric pve_node_nonexistent"},
		{name: "non-pve metric", expr: `node_load1`, wantErr: "unknown metric node_load1"},
		{name: "selector without metric name", expr: `{node="pve1"}`, wantErr: "without a metric name"},
		{name: "unknown matcher label", expr: `pve_node_up{nodename="pve1"}`, wantErr: "has no label nodename"},
		{name: "label of another family", expr: `pve_node_up{name="x"}`, wantErr: "has no label name"},
		{name: "unknown legend label", expr: `pve_node_up`, legend: "{{nodename}}", wantErr: "references label nodename"},
		{name: "legend label of unselected family", expr: `pve_node_up`, legend: "{{name}}", wantErr: "references label name"},
		{name: "invalid PromQL", expr: `pve_node_up{node=~"pve1"`, wantErr: "invalid PromQL"},
		{name: "unresolved variable", expr: `pve_node_up{node=~"$pool"}`, wantErr: "unresolved Grafana variable"},
		{name: "unknown macro", expr: `rate(pve_vm_network_in_bytes_total[$__interval_ms])`, wantErr: "unresolved Grafana variable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTarget(tc.expr, tc.legend, families)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("checkTarget(%q, %q) rejected a valid target: %v", tc.expr, tc.legend, err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("checkTarget(%q, %q) error = %v, want it to contain %q", tc.expr, tc.legend, err, tc.wantErr)
			}
		})
	}

	variables := []struct{ query, wantErr string }{
		{`label_values(pve_node_nonexistent, node)`, "unknown metric pve_node_nonexistent"},
		{`label_values(pve_node_up, nodename)`, "has no label nodename"},
		{`query_result(pve_node_up)`, "unsupported variable query"},
	}
	for _, tc := range variables {
		err := checkVariableQuery(tc.query, families)
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("checkVariableQuery(%q) error = %v, want it to contain %q", tc.query, err, tc.wantErr)
		}
	}
	if err := checkVariableQuery(`label_values(pve_node_up, node)`, families); err != nil {
		t.Errorf("checkVariableQuery(valid) rejected: %v", err)
	}
}
