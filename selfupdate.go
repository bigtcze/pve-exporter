package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

const (
	repoOwner  = "bigtcze"
	repoName   = "pve-exporter"
	releaseAPI = "https://api.github.com/repos/" + repoOwner + "/" + repoName + "/releases/latest"
)

// Seams for tests. Production code never reassigns these; tests replace them
// to point at httptest servers, temporary files and fake restart hooks. The
// size limits protect the updater from unbounded downloads; they are variables
// only so tests can exercise the oversize path with small bodies.
var (
	releaseAPIURL     = releaseAPI
	releaseHTTPClient = &http.Client{Timeout: 30 * time.Second}
	binaryHTTPClient  = &http.Client{Timeout: 5 * time.Minute}
	executablePath    = getExecutablePath
	restartHook       = restartService
	restartCommand    = func() error {
		return exec.Command("systemctl", "restart", "pve-exporter").Run()
	}

	maxReleaseJSONBytes int64 = 1 << 20   // 1 MiB
	maxChecksumsBytes   int64 = 1 << 20   // 1 MiB
	maxBinaryBytes      int64 = 256 << 20 // 256 MiB
)

// errResponseTooLarge is returned when a download exceeds its size limit.
var errResponseTooLarge = errors.New("response exceeds size limit")

// readLimited reads at most limit bytes and fails explicitly instead of
// silently truncating when the source is larger.
func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errResponseTooLarge
	}
	return data, nil
}

// GitHubRelease represents the GitHub release API response
type GitHubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// CheckLatestVersion queries GitHub API for the latest release
func CheckLatestVersion() (*GitHubRelease, error) {
	resp, err := releaseHTTPClient.Get(releaseAPIURL)
	if err != nil {
		return nil, fmt.Errorf("failed to query GitHub API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub API returned status %d", resp.StatusCode)
	}

	body, err := readLimited(resp.Body, maxReleaseJSONBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read GitHub response: %w", err)
	}

	var release GitHubRelease
	if err := json.Unmarshal(body, &release); err != nil {
		return nil, fmt.Errorf("failed to parse GitHub response: %w", err)
	}

	return &release, nil
}

// getBinaryName returns the expected binary name for the current platform
func getBinaryName() string {
	return fmt.Sprintf("pve-exporter-%s-%s", runtime.GOOS, runtime.GOARCH)
}

// isStableRelease reports whether tag is a stable vMAJOR.MINOR.PATCH release
// tag in canonical form. semver.IsValid alone also accepts prereleases, build
// metadata and short forms such as "v1.2", so those are rejected explicitly.
func isStableRelease(tag string) bool {
	return semver.IsValid(tag) && semver.Canonical(tag) == tag && semver.Prerelease(tag) == ""
}

// ciBuildVersion matches the non-tag CI build form "v0.0.0-<short sha>". The
// SHA is not always a valid SemVer prerelease identifier (for example, an
// all-digit SHA with a leading zero), so it is recognised explicitly.
var ciBuildVersion = regexp.MustCompile(`^v0\.0\.0-[0-9a-f]{7,40}$`)

// shouldUpdate reports whether candidate, the latest release tag, should replace
// currentVersion. Candidates must be stable releases; anything else is an error
// so that SelfUpdate stops before downloading. A "dev" build and a CI build
// (ciBuildVersion) always update, since any stable release ranks above v0.0.0.
// Other current versions must be valid SemVer (release tags or build metadata);
// unrecognized values are an error rather than being coerced.
func shouldUpdate(current, candidate string) (bool, error) {
	if !isStableRelease(candidate) {
		return false, fmt.Errorf("refusing update: latest release tag %q is not a stable vMAJOR.MINOR.PATCH version", candidate)
	}
	if current == "dev" || ciBuildVersion.MatchString(current) {
		return true, nil
	}
	if !semver.IsValid(current) {
		return false, fmt.Errorf("cannot compare current version %q with %q", current, candidate)
	}
	return semver.Compare(candidate, current) > 0, nil
}

// findAssetURL finds the download URL for the current platform
func findAssetURL(release *GitHubRelease) (string, error) {
	binaryName := getBinaryName()
	for _, asset := range release.Assets {
		if asset.Name == binaryName {
			return asset.BrowserDownloadURL, nil
		}
	}
	return "", fmt.Errorf("no binary found for platform %s/%s", runtime.GOOS, runtime.GOARCH)
}

// getExecutablePath returns the resolved path of the current executable
func getExecutablePath() (string, error) {
	execPath, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("failed to get executable path: %w", err)
	}
	return resolveExecutablePath(execPath)
}

// resolveExecutablePath resolves symlinks in execPath so the replacement
// targets the real file, not the link.
func resolveExecutablePath(execPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(execPath)
	if err != nil {
		return "", fmt.Errorf("failed to resolve executable path: %w", err)
	}
	return resolved, nil
}

// downloadBinary downloads a binary from URL to a temp file
func downloadBinary(downloadURL, execPath string) (string, error) {
	resp, err := binaryHTTPClient.Get(downloadURL)
	if err != nil {
		return "", fmt.Errorf("failed to download binary: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download failed with status %d", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(execPath), "pve-exporter-update-*")
	if err != nil {
		return "", fmt.Errorf("failed to create temp file: %w", err)
	}
	tmpPath := tmpFile.Name()

	// Copy at most maxBinaryBytes+1 so an oversize body is detected, not truncated.
	n, err := io.Copy(tmpFile, io.LimitReader(resp.Body, maxBinaryBytes+1))
	_ = tmpFile.Close()
	if err == nil && n > maxBinaryBytes {
		err = errResponseTooLarge
	}
	if err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("failed to write binary: %w", err)
	}

	// #nosec G302 -- 0755 is required: the downloaded file must be an executable binary that the service runs
	if err := os.Chmod(tmpPath, 0755); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("failed to chmod binary: %w", err)
	}

	return tmpPath, nil
}

// verifyBinary checks if the downloaded binary is valid and executable
func verifyBinary(tmpPath string) error {
	cmd := exec.Command(tmpPath, "--version")
	output, err := cmd.CombinedOutput()
	if err == nil {
		fmt.Printf("New binary verified: %s", string(output))
		return nil
	}

	// Try with --help as fallback
	cmd = exec.Command(tmpPath, "--help")
	output, err = cmd.CombinedOutput()
	if err == nil {
		fmt.Printf("New binary verified: %s", string(output))
		return nil
	}

	// Check if file is executable using 'file' command
	// #nosec G204 -- fixed executable with no shell; tmpPath is the temp file this process just created
	cmd = exec.Command("file", tmpPath)
	fileOutput, _ := cmd.Output()
	if strings.Contains(string(fileOutput), "executable") {
		fmt.Println("New binary verified.")
		return nil
	}

	return fmt.Errorf("downloaded file is not a valid executable")
}

// replaceExecutable replaces the current executable with the new one
func replaceExecutable(execPath, tmpPath string) error {
	backupPath := execPath + ".bak"
	if err := os.Rename(execPath, backupPath); err != nil {
		return fmt.Errorf("failed to backup current binary: %w", err)
	}

	if err := os.Rename(tmpPath, execPath); err != nil {
		if restoreErr := os.Rename(backupPath, execPath); restoreErr != nil {
			fmt.Printf("CRITICAL: Failed to restore backup: %v\n", restoreErr)
		}
		return fmt.Errorf("failed to install new binary: %w", err)
	}

	_ = os.Remove(backupPath)
	return nil
}

// restartService attempts to restart the pve-exporter systemd service
func restartService() {
	fmt.Println("Restarting service...")
	if err := restartCommand(); err != nil {
		fmt.Printf("Warning: Failed to restart service: %v\n", err)
		fmt.Println("Please restart manually: systemctl restart pve-exporter")
		return
	}
	fmt.Println("Service restarted successfully!")
}

// downloadChecksums downloads and parses the checksums.txt file from a release
func downloadChecksums(release *GitHubRelease) (map[string]string, error) {
	var checksumURL string
	for _, asset := range release.Assets {
		if asset.Name == "checksums.txt" {
			checksumURL = asset.BrowserDownloadURL
			break
		}
	}
	if checksumURL == "" {
		return nil, fmt.Errorf("checksums.txt not found in release assets")
	}

	resp, err := releaseHTTPClient.Get(checksumURL)
	if err != nil {
		return nil, fmt.Errorf("failed to download checksums: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("checksums download failed with status %d", resp.StatusCode)
	}

	body, err := readLimited(resp.Body, maxChecksumsBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read checksums: %w", err)
	}

	checksums := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(body))
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.Fields(line)
		if len(parts) == 2 {
			checksums[parts[1]] = parts[0] // filename -> hash
		}
	}
	return checksums, scanner.Err()
}

// verifyChecksum verifies the SHA256 checksum of a file
func verifyChecksum(filePath, expectedHash string) error {
	// #nosec G304 -- filePath is the temp download path created by downloadBinary, not user input
	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open file for checksum: %w", err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("failed to compute checksum: %w", err)
	}

	actualHash := hex.EncodeToString(h.Sum(nil))
	if actualHash != expectedHash {
		return fmt.Errorf("checksum mismatch: expected %s, got %s", expectedHash, actualHash)
	}
	return nil
}

// dpkgQueryTimeout bounds the ownership query so a stuck dpkg lock or database
// cannot hang the updater.
const dpkgQueryTimeout = 10 * time.Second

// ensureNotPackageManaged refuses self-update when path is owned by a dpkg
// package, since replacing the file would bypass the package manager. The
// result is decided by the exit status only (no localized output is parsed):
// 0 is owned, 1 is not owned, and a missing dpkg-query means the system has no
// dpkg, so the executable is not managed. Any other failure fails closed.
func ensureNotPackageManaged(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), dpkgQueryTimeout)
	defer cancel()
	// #nosec G204 -- fixed executable with no shell; path is the resolved path of this process's executable
	err := exec.CommandContext(ctx, "dpkg-query", "-S", path).Run()
	if err == nil {
		return fmt.Errorf("refusing self-update: %s is owned by a Debian package; download the new .deb and run `sudo apt install ./pve-exporter_<version>_<arch>.deb` instead (see https://github.com/bigtcze/pve-exporter/blob/main/docs/admin/update.md#debian-package)", path)
	}
	if errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return nil
	}
	return fmt.Errorf("refusing self-update: cannot determine whether %s is owned by a package: %w", path, err)
}

// SelfUpdate performs the self-update process
func SelfUpdate(currentVersion string) error {
	fmt.Println("Checking for updates...")

	// Resolve and check the executable before any network access or file change.
	execPath, err := executablePath()
	if err != nil {
		return err
	}
	if err := ensureNotPackageManaged(execPath); err != nil {
		return err
	}

	release, err := CheckLatestVersion()
	if err != nil {
		return fmt.Errorf("failed to check for updates: %w", err)
	}

	fmt.Printf("Current version: %s\n", currentVersion)
	fmt.Printf("Latest version:  %s\n", release.TagName)

	update, err := shouldUpdate(currentVersion, release.TagName)
	if err != nil {
		return err
	}
	if !update {
		fmt.Println("Already running the latest version!")
		return nil
	}

	downloadURL, err := findAssetURL(release)
	if err != nil {
		return err
	}

	fmt.Printf("Downloading %s...\n", getBinaryName())

	tmpPath, err := downloadBinary(downloadURL, execPath)
	if err != nil {
		return err
	}

	checksums, err := downloadChecksums(release)
	if err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("checksum verification is required but failed to download checksums: %w", err)
	}

	binaryName := getBinaryName()
	expectedHash, ok := checksums[binaryName]
	if !ok {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("no checksum found for %s in checksums.txt, aborting update", binaryName)
	}

	if err := verifyChecksum(tmpPath, expectedHash); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("checksum verification failed: %w", err)
	}
	fmt.Println("Checksum verified successfully!")

	if err := verifyBinary(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	if err := replaceExecutable(execPath, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	fmt.Println("Update successful!")
	restartHook()
	return nil
}
