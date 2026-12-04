package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyTOMLAndPrivateSave(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("base_url = \"https://bastion.example\"\nusername = \"alice\"\n[[hosts]]\nname = \"生产#web\"\nasset_index = 1\naccount_index = 2\nprotocol = \"SSH\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.SSHPort != 2222 || c.LogLevel != "warn" || c.LogFormat != "text" || c.LogMaxDays != 7 || c.Hosts[0].Name != "生产#web" || *c.Hosts[0].AccountIndex != 2 {
		t.Fatalf("bad legacy config: %+v", c)
	}
	if err = Save(p, c); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(p); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatal("configuration created extra files")
	}
}

func TestURLAndAliasValidation(t *testing.T) {
	url, err := NormalizeURL("bastion.example/devops_hosts#page")
	if err != nil || url != "https://bastion.example" {
		t.Fatalf("%s: %v", url, err)
	}
	for _, bad := range []string{"", "ftp://example.com", "https://user:secret@example.com"} {
		if _, err := NormalizeURL(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	p := filepath.Join(t.TempDir(), "config.toml")
	os.WriteFile(p, []byte("[[hosts]]\nname='web'\n[[hosts]]\nname='web'\n"), 0600)
	if _, err := Load(p); err == nil {
		t.Fatal("duplicate alias accepted")
	}
}
