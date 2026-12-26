package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// roundTripFunc serves every request from memory, so the fuzzed release and
// checksum code never opens a socket.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// serveFromMemory replaces releaseHTTPClient for one fuzz input. Every request
// receives status 200 with body, so the release and checksum parsers see the
// fuzzed bytes and no network is involved.
func serveFromMemory(tb testing.TB, body []byte) {
	tb.Helper()
	orig := releaseHTTPClient
	tb.Cleanup(func() { releaseHTTPClient = orig })
	releaseHTTPClient = &http.Client{
		Timeout: time.Second,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(body)),
				Request:    r,
			}, nil
		}),
	}
}

// FuzzCheckLatestVersion feeds arbitrary bytes as the release API response. Bad
// JSON must produce an error and no release. A parsed release must flow through
// findAssetURL and shouldUpdate without a violated invariant: a found URL belongs
// to an asset named for this platform, and an update is only ever offered for a
// stable tag.
func FuzzCheckLatestVersion(f *testing.F) {
	name := getBinaryName()
	for _, seed := range []string{
		`{"tag_name":"v1.2.3","assets":[{"name":"` + name + `","browser_download_url":"https://example/bin"}]}`,
		`{"tag_name": `,
		`{"tag_name":"v1.3.0-rc.1","assets":[]}`,
		`{"tag_name":"v1.2","assets":[{"name":"checksums.txt","browser_download_url":"https://example/sums"}]}`,
		`{"tag_name":"v1.2.3","assets":[{"name":"` + name + `","browser_download_url":"https://example/a"},{"name":"` + name + `","browser_download_url":"https://example/b"}]}`,
		`{"tag_name":"v1.0.0","assets":null}`,
	} {
		f.Add([]byte(seed))
	}
	origURL := releaseAPIURL
	f.Cleanup(func() { releaseAPIURL = origURL })
	releaseAPIURL = "https://api.github.invalid/repos/owner/repo/releases/latest"
	f.Fuzz(func(t *testing.T, data []byte) {
		serveFromMemory(t, data)
		release, err := CheckLatestVersion()

		var want GitHubRelease
		jsonErr := json.Unmarshal(data, &want)
		if err != nil {
			if release != nil {
				t.Fatal("error returned together with a release")
			}
			// Bodies over the size limit are rejected before parsing, whatever their JSON.
			if jsonErr == nil && int64(len(data)) <= maxReleaseJSONBytes {
				t.Fatalf("valid JSON rejected: %v", err)
			}
			return
		}
		if jsonErr != nil {
			t.Fatalf("invalid JSON accepted: %v", jsonErr)
		}
		if release.TagName != want.TagName {
			t.Fatalf("tag = %q, want %q", release.TagName, want.TagName)
		}

		if assetURL, err := findAssetURL(release); err == nil {
			if !hasAssetURL(release, name, assetURL) {
				t.Fatalf("findAssetURL returned %q, which is not the URL of a %s asset", assetURL, name)
			}
		}
		if update, err := shouldUpdate("v1.0.0", release.TagName); err == nil && update && !isStableRelease(release.TagName) {
			t.Fatalf("update offered for non-stable tag %q", release.TagName)
		}
	})
}

// hasAssetURL reports whether release has an asset named name with the given URL.
func hasAssetURL(release *GitHubRelease, name, assetURL string) bool {
	for _, a := range release.Assets {
		if a.Name == name && a.BrowserDownloadURL == assetURL {
			return true
		}
	}
	return false
}

// FuzzDownloadChecksums feeds arbitrary bytes as checksums.txt. A body over the size
// limit must fail with errResponseTooLarge. Otherwise every returned name and hash
// must be non-empty, contain no whitespace, and match a two-field line of the
// input, and every name on a two-field line must be present in the result. The
// completeness check applies only when the scanner succeeds, because an over-long
// line stops parsing with an error.
func FuzzDownloadChecksums(f *testing.F) {
	name := getBinaryName()
	for _, seed := range []string{
		"aaaa  " + name + "\nabc123  other-file\n",
		"aaaa  " + name + "\nnot-a-valid-line\n\nabc123  other-file\ntoo many fields here\n",
		"aaaa  " + name + "\nbbbb  " + name + "\n",
		"aaaa  " + name + "\r\nabc123  other-file\r\n",
		strings.Repeat("a", 70*1024) + "  x\n",
		"",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		serveFromMemory(t, data)
		rel := releaseWithAssets("checksums.txt")
		rel.Assets[0].BrowserDownloadURL = "https://checksums.invalid/checksums"

		sums, err := downloadChecksums(rel)
		if int64(len(data)) > maxChecksumsBytes {
			if !errors.Is(err, errResponseTooLarge) {
				t.Fatalf("oversize body (%d bytes) returned err %v, want errResponseTooLarge", len(data), err)
			}
			return
		}

		// Lines of the form "<hash> <name>" with exactly two fields, as the parser sees them.
		// Hashes are keyed by name, and a repeated name keeps its last value.
		pairs := twoFieldPairs(data)
		for n, h := range sums {
			if n == "" || h == "" {
				t.Fatalf("empty entry: name %q hash %q", n, h)
			}
			if strings.ContainsAny(n+h, " \t\r\n\v\f") {
				t.Fatalf("whitespace in entry: name %q hash %q", n, h)
			}
			if !pairs[[2]string{h, n}] {
				t.Fatalf("entry %q=%q has no matching two-field line", n, h)
			}
		}
		if err != nil {
			return
		}
		for pair := range pairs {
			if _, ok := sums[pair[1]]; !ok {
				t.Fatalf("two-field line for %q missing from result", pair[1])
			}
		}
	})
}

// twoFieldPairs returns the (hash, name) pairs of the two-field lines of data,
// using the documented line rule. It is a reference for the result, not a parser.
func twoFieldPairs(data []byte) map[[2]string]bool {
	pairs := make(map[[2]string]bool)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		if fields := strings.Fields(scanner.Text()); len(fields) == 2 {
			pairs[[2]string{fields[0], fields[1]}] = true
		}
	}
	return pairs
}
