package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Darley-Wey/topsag-ssh/v2/internal/config"
	"github.com/pelletier/go-toml/v2"
)

func runCLI(args ...string) (string, string, error) {
	c := New("test")
	var out, stderr bytes.Buffer
	c.SetArgs(args)
	c.SetOut(&out)
	c.SetErr(&stderr)
	c.SetIn(strings.NewReader(""))
	err := c.Execute()
	return out.String(), stderr.String(), err
}

func TestConfigCommandsPersistAcrossInvocations(t *testing.T) {
	t.Setenv("TOPSAG_SSH_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("TOPSAG_PASSWORD", "")
	for _, pair := range [][2]string{{"domain", "bastion.example"}, {"username", "alice"}, {"legacy_tls", "true"}, {"insecure", "false"}, {"ssh_port", "2200"}, {"language", "en-us"}} {
		if _, _, err := runCLI("config", "set", pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, pair := range [][2]string{{"url", "https://bastion.example"}, {"username", "alice@default"}, {"legacy_tls", "true"}, {"insecure", "false"}, {"ssh_port", "2200"}, {"language", "en-us"}} {
		out, _, err := runCLI("config", "get", pair[0])
		if err != nil || strings.TrimSpace(out) != pair[1] {
			t.Fatalf("get %s: %q %v", pair[0], out, err)
		}
	}
	out, stderr, err := runCLI("config", "show")
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err = toml.Unmarshal([]byte(out), &settings); err != nil || settings["legacy_tls"] != true || settings["insecure"] != false {
		t.Fatalf("show: %s %v", out, err)
	}
	if !strings.Contains(stderr, config.DefaultPath()) {
		t.Fatal("show did not identify config source")
	}
	out, _, err = runCLI("config", "path")
	if err != nil || strings.TrimSpace(out) != config.DefaultPath() {
		t.Fatal("path mismatch")
	}
}

func TestExplicitConfigOverridesEnvironmentForWritesAndGuidance(t *testing.T) {
	t.Setenv("TOPSAG_USERNAME", "")
	dir := t.TempDir()
	envPath, explicitPath := filepath.Join(dir, "env.toml"), filepath.Join(dir, "folder with spaces", "custom.toml")
	t.Setenv("TOPSAG_SSH_CONFIG", envPath)
	if _, _, err := runCLI("--config", explicitPath, "config", "set", "url", "bastion.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatal("wrote environment config instead of explicit file")
	}
	before, _ := os.ReadFile(explicitPath)
	out, _, err := runCLI("--config", explicitPath, "assets")
	if err == nil || out != "" || !strings.Contains(err.Error(), explicitPath) || !strings.Contains(err.Error(), "config set username alice") {
		t.Fatalf("missing username guidance: %q %v", out, err)
	}
	after, _ := os.ReadFile(explicitPath)
	if !bytes.Equal(before, after) {
		t.Fatal("error handling changed config")
	}
}

func TestMissingDefaultConfigurationHasActionableGuidance(t *testing.T) {
	t.Setenv("TOPSAG_SSH_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, _, err := runCLI("assets")
	if err == nil || !strings.Contains(err.Error(), config.DefaultPath()) || !strings.Contains(err.Error(), "config set base_url https://bastion.example.com") {
		t.Fatalf("missing default config guidance: %v", err)
	}
	if _, err = os.Stat(config.DefaultPath()); !os.IsNotExist(err) {
		t.Fatal("error handling created a config")
	}
	_, _, err = runCLI("config", "show")
	if err != nil {
		t.Fatal("show should work before login", err)
	}
}

func TestTemporaryOverridesDoNotChangeSavedSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	config.Set(path, "insecure", "true")
	config.Set(path, "legacy_tls", "true")
	for _, key := range []string{"insecure", "legacy_tls"} {
		out, _, err := runCLI("--config", path, "--insecure=false", "--legacy-tls=false", "config", "get", key)
		if err != nil || strings.TrimSpace(out) != "true" {
			t.Fatalf("temporary overrides changed saved settings: %q %v", out, err)
		}
	}
}
