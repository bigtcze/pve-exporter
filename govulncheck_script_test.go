package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// govulnStub stands in for govulncheck on PATH. The script scans the base commit
// in a worktree under a "govulncheck-base." temp directory and the head in the
// checkout, so the stub picks the fixture from its working directory. It prints
// that JSON stream, or fails when the "error" fixture exists.
const govulnStub = `#!/usr/bin/env bash
set -eu
if [ -f "$GOVULN_FIXTURES/error" ]; then
  echo "stub: scanner failure" >&2
  exit 3
fi
case "$PWD" in
  */govulncheck-base.*/base) which=base ;;
  *) which=head ;;
esac
# Record the toolchain each side was scanned with, so the test can check it.
printf '%s' "${GOTOOLCHAIN:-unset}" > "$GOVULN_FIXTURES/$which.toolchain"
cat "$GOVULN_FIXTURES/$which.json"
`

// Finding lines in the shape govulncheck -format json emits (see
// internal/govulncheck in golang.org/x/vuln). A symbol-level finding has a
// function in its trace; a module-level or package-level finding does not.
const (
	calledA = `{"finding":{"osv":"GO-2026-0001","fixed_version":"v1.2.3","trace":[{"module":"example.com/dep","version":"v1.0.0","package":"example.com/dep/pkg","function":"Dangerous"}]}}`
	calledB = `{"finding":{"osv":"GO-2026-0002","fixed_version":"v2.0.0","trace":[{"module":"example.com/other","version":"v1.0.0","package":"example.com/other","function":"Parse"}]}}`
	// Same advisory and package as calledDec, but the call is on another receiver.
	calledDecParse   = `{"finding":{"osv":"GO-2026-0004","fixed_version":"v1.2.3","trace":[{"module":"example.com/codec","version":"v1.0.0","package":"example.com/codec","receiver":"Dec","function":"Parse"}]}}`
	calledOtherParse = `{"finding":{"osv":"GO-2026-0004","fixed_version":"v1.2.3","trace":[{"module":"example.com/codec","version":"v1.0.0","package":"example.com/codec","receiver":"Other","function":"Parse"}]}}`
	// Imported module only: no function in the trace.
	importedOnly = `{"finding":{"osv":"GO-2026-0003","fixed_version":"v3.0.0","trace":[{"module":"example.com/module","version":"v1.0.0"}]}}`
	// The same advisory, but now called at a different symbol.
	calledNewSymbol = `{"finding":{"osv":"GO-2026-0001","fixed_version":"v1.2.3","trace":[{"module":"example.com/dep","version":"v1.0.0","package":"example.com/dep/pkg","function":"OtherCall"}]}}`
	configLine      = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.11.0","db":"https://vuln.go.dev","scan_level":"symbol","scan_mode":"source"}}`
)

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestGovulncheckScansEachSideWithItsOwnToolchain covers a Go upgrade PR. The
// base go.mod asks for an older Go than the head, and the installed Go is the
// head's. Each side must be scanned with the toolchain its own go.mod declares,
// or a stdlib finding that exists only in the newer Go would count as inherited.
func TestGovulncheckScansEachSideWithItsOwnToolchain(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not on PATH")
	}
	script, err := filepath.Abs("scripts/govulncheck.sh")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		baseGoMod string
		headGoMod string
		wantBase  string // GOTOOLCHAIN for the base scan
		wantHead  string // GOTOOLCHAIN for the head scan
	}{
		{
			name:      "upgrade: base go 1.27.4, head go 1.27.5",
			baseGoMod: "module example.com/repo\n\ngo 1.27.4\n",
			headGoMod: "module example.com/repo\n\ngo 1.27.5\n",
			wantBase:  "go1.27.4",
			wantHead:  "go1.27.5",
		},
		{
			name:      "toolchain line wins over go line",
			baseGoMod: "module example.com/repo\n\ngo 1.27.4\n\ntoolchain go1.27.5\n",
			headGoMod: "module example.com/repo\n\ngo 1.27.5\n",
			wantBase:  "go1.27.5",
			wantHead:  "go1.27.5",
		},
		{
			name:      "toolchain default falls back to go line",
			baseGoMod: "module example.com/repo\n\ngo 1.27.4\n\ntoolchain default\n",
			headGoMod: "module example.com/repo\n\ngo 1.27.5\n",
			wantBase:  "go1.27.4",
			wantHead:  "go1.27.5",
		},
		{
			name:      "two-part go line names the .0 release",
			baseGoMod: "module example.com/repo\n\ngo 1.27\n",
			headGoMod: "module example.com/repo\n\ngo 1.27.5\n",
			wantBase:  "go1.27.0",
			wantHead:  "go1.27.5",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			gitInRepo(t, repo, "init", "-q")
			gitInRepo(t, repo, "config", "core.hooksPath", "/dev/null")
			if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte(tc.baseGoMod), 0o600); err != nil {
				t.Fatal(err)
			}
			gitInRepo(t, repo, "add", "go.mod")
			gitInRepo(t, repo, "commit", "-q", "-m", "base")
			baseSHA := gitInRepo(t, repo, "rev-parse", "HEAD")
			if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte(tc.headGoMod), 0o600); err != nil {
				t.Fatal(err)
			}
			gitInRepo(t, repo, "commit", "-q", "-am", "head")

			fixtures := t.TempDir()
			writeLines(t, filepath.Join(fixtures, "base.json"), configLine)
			writeLines(t, filepath.Join(fixtures, "head.json"), configLine)

			bin := t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "govulncheck"), []byte(govulnStub), 0o755); err != nil {
				t.Fatal(err)
			}
			// Use the test-process GOTOOLCHAIN override ("auto" stands in for the
			// installed-Go case the bug depends on).
			cmd := exec.Command("bash", script, "--new-since", baseSHA)
			cmd.Dir = repo
			cmd.Env = append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GOVULN_FIXTURES="+fixtures,
				"GOTOOLCHAIN=auto",
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("script failed: %v\nstderr: %s", err, stderr.String())
			}

			gotBase := readFile(t, filepath.Join(fixtures, "base.toolchain"))
			gotHead := readFile(t, filepath.Join(fixtures, "head.toolchain"))
			if gotBase != tc.wantBase {
				t.Errorf("base scanned with GOTOOLCHAIN=%q, want %q", gotBase, tc.wantBase)
			}
			if gotHead != tc.wantHead {
				t.Errorf("head scanned with GOTOOLCHAIN=%q, want %q", gotHead, tc.wantHead)
			}
		})
	}

	// A go.mod with neither a go nor a toolchain line must fail closed, not scan
	// with whatever Go happens to be installed.
	t.Run("missing go line fails closed", func(t *testing.T) {
		repo := t.TempDir()
		gitInRepo(t, repo, "init", "-q")
		gitInRepo(t, repo, "config", "core.hooksPath", "/dev/null")
		if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/repo\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gitInRepo(t, repo, "add", "go.mod")
		gitInRepo(t, repo, "commit", "-q", "-m", "base")
		baseSHA := gitInRepo(t, repo, "rev-parse", "HEAD")

		fixtures := t.TempDir()
		writeLines(t, filepath.Join(fixtures, "base.json"), configLine)
		writeLines(t, filepath.Join(fixtures, "head.json"), configLine)
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "govulncheck"), []byte(govulnStub), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", script, "--new-since", baseSHA)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
			"GOVULN_FIXTURES="+fixtures,
		)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err == nil {
			t.Fatalf("script succeeded on a go.mod without a go line; stderr: %s", stderr.String())
		}
		if _, err := os.Stat(filepath.Join(fixtures, "base.toolchain")); err == nil {
			t.Error("base was scanned although go.mod has no go line")
		}
	})
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGovulncheckNewSinceScript(t *testing.T) {
	script, err := filepath.Abs("scripts/govulncheck.sh")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		base []string // JSON lines printed for the base commit scan
		head []string // JSON lines printed for the head commit scan
		// headError makes the stub fail for the head scan.
		headError bool
		wantErr   string // substring of stderr; empty means success
		wantOut   string // substring of stdout on success
	}{
		{
			name:    "new called finding fails",
			base:    []string{configLine},
			head:    []string{configLine, calledA},
			wantErr: "GO-2026-0001",
		},
		{
			name:    "inherited called finding passes",
			base:    []string{configLine, calledA},
			head:    []string{configLine, calledA},
			wantOut: "no new called vulnerabilities",
		},
		{
			name:    "imported-only finding is ignored",
			base:    []string{configLine},
			head:    []string{configLine, importedOnly},
			wantOut: "no new called vulnerabilities",
		},
		{
			name:    "already-known advisory at a new symbol fails",
			base:    []string{configLine, calledA},
			head:    []string{configLine, calledNewSymbol},
			wantErr: "GO-2026-0001",
		},
		{
			name:    "new call on another receiver of the same advisory fails",
			base:    []string{configLine, calledDecParse},
			head:    []string{configLine, calledDecParse, calledOtherParse},
			wantErr: "GO-2026-0004",
		},
		{
			name:    "stream without a config message fails closed",
			base:    []string{configLine},
			head:    []string{calledA},
			wantErr: "no config message",
		},
		{
			name:    "empty scanner output fails closed",
			base:    []string{configLine},
			head:    []string{},
			wantErr: "no config message",
		},
		{
			name:    "finding removed on head passes",
			base:    []string{configLine, calledA, calledB},
			head:    []string{configLine, calledB},
			wantOut: "no new called vulnerabilities",
		},
		{
			name:      "scanner error fails closed",
			base:      []string{configLine},
			head:      []string{configLine},
			headError: true,
			wantErr:   "govulncheck failed",
		},
		{
			name:    "unreadable JSON fails closed",
			base:    []string{configLine},
			head:    []string{configLine, "not json at all"},
			wantErr: "unreadable JSON",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			gitInRepo(t, repo, "init", "-q")
			gitInRepo(t, repo, "config", "core.hooksPath", "/dev/null")
			if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/repo\n\ngo 1.27.5\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			gitInRepo(t, repo, "add", "go.mod")
			gitInRepo(t, repo, "commit", "-q", "-m", "base")
			baseSHA := gitInRepo(t, repo, "rev-parse", "HEAD")
			gitInRepo(t, repo, "commit", "-q", "--allow-empty", "-m", "head")

			fixtures := t.TempDir()
			writeLines(t, filepath.Join(fixtures, "base.json"), tc.base...)
			writeLines(t, filepath.Join(fixtures, "head.json"), tc.head...)
			if tc.headError {
				// The stub fails for every scan, so the head scan (run first) errors.
				writeLines(t, filepath.Join(fixtures, "error"))
			}

			bin := t.TempDir()
			stub := filepath.Join(bin, "govulncheck")
			if err := os.WriteFile(stub, []byte(govulnStub), 0o755); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command("bash", script, "--new-since", baseSHA)
			cmd.Dir = repo
			cmd.Env = append(os.Environ(),
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
				"GOVULN_FIXTURES="+fixtures,
			)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			err := cmd.Run()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("script failed: %v\nstderr: %s", err, stderr.String())
				}
				if !strings.Contains(stdout.String(), tc.wantOut) {
					t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tc.wantOut)
				}
				return
			}
			if err == nil {
				t.Fatalf("script succeeded, want error containing %q\nstdout: %s", tc.wantErr, stdout.String())
			}
			if !strings.Contains(stderr.String(), tc.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tc.wantErr)
			}
		})
	}
}
