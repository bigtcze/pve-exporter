package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// FuzzLoadFromFile feeds arbitrary YAML to LoadFromFile through a single temp file.
// Environment overrides are cleared so the outcome depends only on the input. An
// error must come with a nil config. A success must satisfy every guarantee that
// Validate documents.
func FuzzLoadFromFile(f *testing.F) {
	for _, key := range []string{"PVE_HOST", "PVE_USER", "PVE_PASSWORD", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET", "PVE_REALM", "PVE_INSECURE_SKIP_VERIFY", "LISTEN_ADDRESS", "METRICS_PATH"} {
		f.Setenv(key, "")
	}
	example, err := os.ReadFile("../config.example.yml")
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		string(example),
		"proxmox:\n  host: \"pve.local\"\n  password: \"x\"\n  timeout: 45s\n",
		"proxmox:\n  host: \"pve.local\"\n  password: \"x\"\n  timeout: 45\n",
		"proxmox:\n  host: \"pve.local\"\n  password: \"x\"\n  timeout: 500ms\n",
		"proxmox:\n  host: \"pve.local\"\n  password: \"x\"\n  unknown_option: true\nserver:\n  listen_address: \":9333\"\n  bogus: 1\n",
		"proxmox:\n  host: \"a.local\"\n  host: \"b.local\"\n  password: \"x\"\n",
		"proxmox:\n\thost: a\n",
		"proxmox:\n  host: \"localhost\"\n  port: 8006\n  token_id: \"user@pam!token\"\n  token_secret: \"secret\"\n",
		"proxmox:\n  host: \"localhost\"\n  port: 8006\n  token_id: \"badformat\"\n  token_secret: \"secret\"\n",
		"proxmox:\n  host: \"localhost\"\n  port: 0\n  password: \"x\"\n",
		"proxmox:\n  host: \"localhost\"\n  port: 70000\n  password: \"x\"\n",
		"proxmox:\n  host: \"localhost\"\n  password: \"x\"\nserver:\n  metrics_path: \"metrics\"\n",
		"proxmox:\n  host: \"\"\n  password: \"x\"\n",
	} {
		f.Add([]byte(seed))
	}

	path := filepath.Join(f.TempDir(), "config.yml")
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := LoadFromFile(path)
		if err != nil {
			if cfg != nil {
				t.Fatal("error returned together with a config")
			}
			return
		}
		checkLoadedConfig(t, cfg)
	})
}

// checkLoadedConfig asserts the guarantees Validate documents for an accepted config.
func checkLoadedConfig(t *testing.T, cfg *Config) {
	t.Helper()
	p := cfg.Proxmox
	if p.Host == "" {
		t.Fatal("accepted config has an empty host")
	}
	if p.Port < 1 || p.Port > 65535 {
		t.Fatalf("accepted port %d outside 1..65535", p.Port)
	}
	if p.Timeout < time.Second {
		t.Fatalf("accepted timeout %v below 1s", p.Timeout)
	}
	if m := cfg.Server.MetricsPath; m != "" && !strings.HasPrefix(m, "/") {
		t.Fatalf("accepted metrics path %q without a leading slash", m)
	}
	if p.TokenID != "" && !strings.Contains(p.TokenID, "!") {
		t.Fatalf("accepted token_id %q without '!'", p.TokenID)
	}
	if p.Password == "" && (p.TokenID == "" || p.TokenSecret == "") {
		t.Fatal("accepted config with no password and no complete token")
	}
}
