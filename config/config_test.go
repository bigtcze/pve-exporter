package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadFromFile(t *testing.T) {
	content := []byte(`
proxmox:
  host: "test.proxmox.com"
  port: 8006
  user: "test@pam"
  password: "password123"
  insecure_skip_verify: true

server:
  listen_address: ":9090"
  metrics_path: "/test-metrics"
`)
	tmpfile, err := os.CreateTemp("", "config-*.yml")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpfile.Name()) }()

	if _, err := tmpfile.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tmpfile.Close(); err != nil {
		t.Fatal(err)
	}

	cfg, err := LoadFromFile(tmpfile.Name())
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}

	if cfg.Proxmox.Host != "test.proxmox.com" {
		t.Errorf("expected host 'test.proxmox.com', got '%s'", cfg.Proxmox.Host)
	}
	if cfg.Proxmox.User != "test@pam" {
		t.Errorf("expected user 'test@pam', got '%s'", cfg.Proxmox.User)
	}
	if cfg.Server.ListenAddress != ":9090" {
		t.Errorf("expected listen address ':9090', got '%s'", cfg.Server.ListenAddress)
	}
}

func writeConfigFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadFromFileTimeoutDuration(t *testing.T) {
	cfg, err := LoadFromFile(writeConfigFile(t, `
proxmox:
  host: "pve.local"
  password: "x"
  timeout: 45s
`))
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if cfg.Proxmox.Timeout != 45*time.Second {
		t.Errorf("expected timeout 45s, got %v", cfg.Proxmox.Timeout)
	}
}

func TestLoadFromFileTimeoutRejectsInteger(t *testing.T) {
	_, err := LoadFromFile(writeConfigFile(t, `
proxmox:
  host: "pve.local"
  password: "x"
  timeout: 45
`))
	if err == nil {
		t.Fatal("expected error for integer timeout, got nil")
	}
	if !strings.Contains(err.Error(), "failed to parse config file") {
		t.Errorf("expected parse error, got %v", err)
	}
}

func TestLoadFromFileTimeoutAutoFixesTooSmall(t *testing.T) {
	cfg, err := LoadFromFile(writeConfigFile(t, `
proxmox:
  host: "pve.local"
  password: "x"
  timeout: 500ms
`))
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}
	if cfg.Proxmox.Timeout != 30*time.Second {
		t.Errorf("expected timeout reset to 30s, got %v", cfg.Proxmox.Timeout)
	}
}

func TestLoadFromFileIgnoresUnknownKeys(t *testing.T) {
	cfg, err := LoadFromFile(writeConfigFile(t, `
proxmox:
  host: "pve.local"
  password: "x"
  unknown_option: true
server:
  listen_address: ":9333"
  bogus: 1
`))
	if err != nil {
		t.Fatalf("expected unknown keys to be ignored, got %v", err)
	}
	if cfg.Server.ListenAddress != ":9333" {
		t.Errorf("expected listen address ':9333', got %q", cfg.Server.ListenAddress)
	}
}

func TestLoadFromFileRejectsDuplicateKeys(t *testing.T) {
	_, err := LoadFromFile(writeConfigFile(t, `
proxmox:
  host: "a.local"
  host: "b.local"
  password: "x"
`))
	if err == nil {
		t.Fatal("expected duplicate key error, got nil")
	}
	if !strings.Contains(err.Error(), "already defined") {
		t.Errorf("expected duplicate key message, got %v", err)
	}
}

func TestLoadFromFileRejectsMalformedYAML(t *testing.T) {
	_, err := LoadFromFile(writeConfigFile(t, "proxmox:\n\thost: a\n"))
	if err == nil {
		t.Fatal("expected malformed YAML error, got nil")
	}
	if !strings.Contains(err.Error(), "failed to parse config file") {
		t.Errorf("expected parse error, got %v", err)
	}
}

func TestLoadFromFileMissingFile(t *testing.T) {
	_, err := LoadFromFile(filepath.Join(t.TempDir(), "absent.yml"))
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
	if !strings.Contains(err.Error(), "failed to read config file") {
		t.Errorf("expected read error, got %v", err)
	}
}

func TestLoadFromEnv(t *testing.T) {
	_ = os.Setenv("PVE_HOST", "env.proxmox.com")
	_ = os.Setenv("PVE_USER", "env@pam")
	_ = os.Setenv("PVE_PASSWORD", "envpass")
	_ = os.Setenv("LISTEN_ADDRESS", ":9111")
	defer func() {
		_ = os.Unsetenv("PVE_HOST")
		_ = os.Unsetenv("PVE_USER")
		_ = os.Unsetenv("PVE_PASSWORD")
		_ = os.Unsetenv("LISTEN_ADDRESS")
	}()

	cfg, err := LoadFromFile("")
	if err != nil {
		t.Fatalf("LoadFromFile failed: %v", err)
	}

	if cfg.Proxmox.Host != "env.proxmox.com" {
		t.Errorf("expected host 'env.proxmox.com', got '%s'", cfg.Proxmox.Host)
	}
	if cfg.Proxmox.User != "env@pam" {
		t.Errorf("expected user 'env@pam', got '%s'", cfg.Proxmox.User)
	}
	if cfg.Server.ListenAddress != ":9111" {
		t.Errorf("expected listen address ':9111', got '%s'", cfg.Server.ListenAddress)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid password auth",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:     "localhost",
					Port:     8006,
					User:     "root@pam",
					Password: "password",
				},
			},
			wantErr: false,
		},
		{
			name: "valid token auth",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:        "localhost",
					Port:        8006,
					TokenID:     "user@pam!token",
					TokenSecret: "secret",
				},
			},
			wantErr: false,
		},
		{
			name: "missing host",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:     "",
					Port:     8006,
					User:     "root@pam",
					Password: "password",
				},
			},
			wantErr: true,
		},
		{
			name: "missing auth",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host: "localhost",
					Port: 8006,
				},
			},
			wantErr: true,
		},
		{
			name: "invalid port too low",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:     "localhost",
					Port:     0,
					Password: "x",
				},
			},
			wantErr: true,
		},
		{
			name: "invalid port too high",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:     "localhost",
					Port:     70000,
					Password: "x",
				},
			},
			wantErr: true,
		},
		{
			name: "valid port",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:     "localhost",
					Port:     8006,
					Password: "x",
				},
			},
			wantErr: false,
		},
		{
			name: "invalid metrics path",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:     "localhost",
					Port:     8006,
					Password: "x",
				},
				Server: ServerConfig{MetricsPath: "metrics"},
			},
			wantErr: true,
		},
		{
			name: "invalid token format",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:        "localhost",
					Port:        8006,
					TokenID:     "badformat",
					TokenSecret: "secret",
				},
			},
			wantErr: true,
		},
		{
			name: "valid token format",
			cfg: Config{
				Proxmox: ProxmoxConfig{
					Host:        "localhost",
					Port:        8006,
					TokenID:     "user@pam!token",
					TokenSecret: "secret",
				},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestConfigExampleMatchesDefaultsAndInstallGuide(t *testing.T) {
	for _, key := range []string{"PVE_HOST", "PVE_USER", "PVE_PASSWORD", "PVE_TOKEN_ID", "PVE_TOKEN_SECRET", "PVE_INSECURE_SKIP_VERIFY", "LISTEN_ADDRESS", "METRICS_PATH"} {
		t.Setenv(key, "")
	}

	cfg, err := LoadFromFile("../config.example.yml")
	if err != nil {
		t.Fatalf("LoadFromFile(config.example.yml) failed: %v", err)
	}
	if cfg.Proxmox.TokenID != "monitoring@pve!exporter" || cfg.Proxmox.TokenSecret == "" {
		t.Errorf("expected active token auth, got token_id=%q", cfg.Proxmox.TokenID)
	}
	if cfg.Proxmox.Password != "" || cfg.Proxmox.User != "root@pam" {
		t.Errorf("expected no active password and default user, got user=%q password set=%v", cfg.Proxmox.User, cfg.Proxmox.Password != "")
	}
	if !cfg.Proxmox.InsecureSkipVerify {
		t.Error("expected insecure_skip_verify true, the application default")
	}
	if cfg.Proxmox.Timeout != 30*time.Second {
		t.Errorf("expected timeout 30s, got %v", cfg.Proxmox.Timeout)
	}
	if cfg.Server.ListenAddress != ":9221" || cfg.Server.MetricsPath != "/metrics" {
		t.Errorf("expected :9221 and /metrics, got %q and %q", cfg.Server.ListenAddress, cfg.Server.MetricsPath)
	}

	example, err := os.ReadFile("../config.example.yml")
	if err != nil {
		t.Fatal(err)
	}
	install, err := os.ReadFile("../docs/admin/install.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(install), string(example)) {
		t.Error("docs/admin/install.md does not contain config.example.yml verbatim; keep the install heredoc in sync")
	}
}

func TestGetEnvBool(t *testing.T) {
	_ = os.Setenv("TEST_BOOL_TRUE", "true")
	_ = os.Setenv("TEST_BOOL_1", "1")
	_ = os.Setenv("TEST_BOOL_FALSE", "false")
	defer func() {
		_ = os.Unsetenv("TEST_BOOL_TRUE")
		_ = os.Unsetenv("TEST_BOOL_1")
		_ = os.Unsetenv("TEST_BOOL_FALSE")
	}()

	if !getEnvBool("TEST_BOOL_TRUE", false) {
		t.Error("expected true for 'true'")
	}
	if !getEnvBool("TEST_BOOL_1", false) {
		t.Error("expected true for '1'")
	}
	if getEnvBool("TEST_BOOL_FALSE", true) {
		t.Error("expected false for 'false'")
	}
	if !getEnvBool("NON_EXISTENT", true) {
		t.Error("expected default value true")
	}
}
