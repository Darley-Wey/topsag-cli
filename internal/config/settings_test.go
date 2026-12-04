package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestSetPreservesUnrelatedValuesAndRepairsTypes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	before := "base_url = 'https://old.example'\nusername = 'alice'\nlegacy_tls = 'incorrect'\nextra = 'keep me'\n[[hosts]]\nname = 'web'\nasset_id = 'id-1'\naccount = 'ops'\n"
	if err := os.WriteFile(path, []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected incorrectly typed legacy_tls to fail loading")
	}
	if _, _, err := Set(path, "legacy_tls", "true"); err != nil {
		t.Fatal(err)
	}
	key, value, err := Set(path, "domain", "bastion.example:8443/devops_hosts")
	if err != nil || key != "base_url" || value != "https://bastion.example:8443" {
		t.Fatalf("%s = %v: %v", key, value, err)
	}
	if _, _, err = Set(path, "legacy_tls", "false"); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.LegacyTLS || c.Username != "alice" || !reflect.DeepEqual(c.Hosts, []Host{{Name: "web", AssetID: "id-1", Account: "ops"}}) {
		t.Fatalf("unrelated settings changed: %+v", c)
	}
	b, _ := os.ReadFile(path)
	var document map[string]any
	if err = toml.Unmarshal(b, &document); err != nil || document["extra"] != "keep me" {
		t.Fatal("unknown field lost")
	}
}

func TestInvalidSettingsDoNotWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	before := []byte("base_url = 'https://bastion.example'\n")
	os.WriteFile(path, before, 0600)
	for _, pair := range [][2]string{
		{"domain", "ftp://example.com"}, {"base_url", "https://example.com:65536"}, {"username", ""},
		{"insecure", "yes"}, {"legacy_tls", "1"}, {"ssh_port", "0"}, {"ssh_port", "65536"},
		{"language", ""}, {"log_level", "verbose"}, {"log_format", "xml"}, {"log_dir", "/tmp/\nbad"},
		{"log_max_days", "-1"}, {"log_max_days", "366"}, {"log_max_days", "abc"},
		{"password", "secret"}, {"unknown", "value"},
	} {
		if _, _, err := Set(path, pair[0], pair[1]); err == nil {
			t.Errorf("accepted %v", pair)
		}
		after, _ := os.ReadFile(path)
		if string(after) != string(before) {
			t.Fatalf("invalid update changed file for %s", pair[0])
		}
	}
	broken := []byte("base_url = 'unterminated\n")
	os.WriteFile(path, broken, 0600)
	if _, _, err := Set(path, "domain", "bastion.example"); err == nil {
		t.Fatal("silently replaced invalid TOML")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(broken) {
		t.Fatal("invalid TOML was overwritten")
	}
}

func TestLogSettingsPersistAndValidate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	for _, tc := range []struct {
		key, raw string
		want     any
	}{
		{"log-level", "DEBUG", "debug"},
		{"log_format", "JSON", "json"},
		{"log_dir", "/tmp/custom-logs", "/tmp/custom-logs"},
		{"log_max_days", "0", 0},
	} {
		_, got, err := Set(path, tc.key, tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("Set(%s, %q) = (%v, %v)", tc.key, tc.raw, got, err)
		}
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.LogLevel != "debug" || c.LogFormat != "json" || c.LogDir != "/tmp/custom-logs" || c.LogMaxDays != 0 {
		t.Fatalf("unexpected loaded log settings: %+v", c)
	}
	// Reset log_dir back to OS default with empty string.
	if _, got, err := Set(path, "log_dir", ""); err != nil || got != "" {
		t.Fatalf("reset log_dir: %v %v", got, err)
	}
	c, err = Load(path)
	if err != nil || c.LogDir != "" {
		t.Fatalf("expected empty log_dir after reset: %+v %v", c, err)
	}
}
