package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// releaseTrickyBody contains content that must reach the release notes file
// verbatim: a bare EOF line (GITHUB_OUTPUT heredoc delimiter), command
// substitution, backticks and an Actions expression.
const releaseTrickyBody = "Line one.\nEOF\n$(echo injected)\n`backtick` ${{ github.token }}\n\n- item\n"

const releaseSubject = "v1.2.3 - Dependency refresh"

func gitInRepo(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{
		"-c", "user.name=test",
		"-c", "user.email=test@example.invalid",
		"-c", "commit.gpgSign=false",
		"-c", "tag.gpgSign=false",
	}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestReleaseNotesScript(t *testing.T) {
	script, err := filepath.Abs("scripts/release-notes.sh")
	if err != nil {
		t.Fatal(err)
	}
	validMessage := releaseSubject + "\n\n" + releaseTrickyBody

	tests := []struct {
		name        string
		tag         string
		lightweight bool
		message     string
		// sha overrides GITHUB_SHA when set; otherwise the tagged commit is used.
		sha     string
		wantErr string // substring of the ::error:: message; empty means success
	}{
		{name: "stable annotated tag keeps body verbatim", tag: "v1.2.3", message: validMessage},
		{name: "lightweight tag", tag: "v1.2.3", lightweight: true, wantErr: "annotated tag object"},
		{name: "empty body", tag: "v1.2.3", message: releaseSubject + "\n", wantErr: "empty message body"},
		{name: "placeholder body", tag: "v1.2.3", message: releaseSubject + "\n\nTODO\n", wantErr: "placeholder"},
		{name: "body repeats subject", tag: "v1.2.3", message: releaseSubject + "\n\n" + releaseSubject + "\n", wantErr: "repeats the subject"},
		{name: "pre-release tag", tag: "v1.2.3-rc.1", message: validMessage, wantErr: "not a stable SemVer"},
		{name: "two-part tag", tag: "v1.2", message: validMessage, wantErr: "not a stable SemVer"},
		{name: "tag without v prefix", tag: "1.2.3", message: validMessage, wantErr: "not a stable SemVer"},
		{name: "tag on another commit", tag: "v1.2.3", message: validMessage, sha: strings.Repeat("0", 40), wantErr: "points to"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			gitInRepo(t, repo, "init", "-q")
			gitInRepo(t, repo, "commit", "-q", "--allow-empty", "-m", "init")
			head := gitInRepo(t, repo, "rev-parse", "HEAD")

			if tc.lightweight {
				gitInRepo(t, repo, "tag", tc.tag)
			} else {
				msgFile := filepath.Join(t.TempDir(), "message")
				if err := os.WriteFile(msgFile, []byte(tc.message), 0o600); err != nil {
					t.Fatal(err)
				}
				gitInRepo(t, repo, "tag", "-a", "-F", msgFile, tc.tag)
			}

			sha := head
			if tc.sha != "" {
				sha = tc.sha
			}
			outFile := filepath.Join(t.TempDir(), "release-notes.md")
			cmd := exec.Command("bash", script, tc.tag, outFile)
			cmd.Dir = repo
			cmd.Env = append(os.Environ(), "GITHUB_SHA="+sha)
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr

			err := cmd.Run()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("script failed: %v\nstderr: %s", err, stderr.String())
				}
				if got := strings.TrimSpace(stdout.String()); got != releaseSubject {
					t.Errorf("release name = %q, want %q", got, releaseSubject)
				}
				notes, err := os.ReadFile(outFile)
				if err != nil {
					t.Fatal(err)
				}
				if string(notes) != releaseTrickyBody {
					t.Errorf("release notes = %q, want %q", notes, releaseTrickyBody)
				}
				return
			}
			if err == nil {
				t.Fatalf("script succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(stderr.String(), "::error::") || !strings.Contains(stderr.String(), tc.wantErr) {
				t.Errorf("stderr = %q, want ::error:: containing %q", stderr.String(), tc.wantErr)
			}
		})
	}
}
