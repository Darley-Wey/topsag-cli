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
	for _, pair := range [][2]string{{"domain", "ftp://example.com"}, {"base_url", "https://example.com:65536"}, {"username", ""}, {"insecure", "yes"}, {"legacy_tls", "1"}, {"ssh_port", "0"}, {"ssh_port", "65536"}, {"language", ""}, {"password", "secret"}, {"unknown", "value"}} {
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
