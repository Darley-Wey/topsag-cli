package topsag

import (
	"strings"
	"testing"
)

func labeledAsset(id, name, ip string) Asset {
	return Asset{ID: Scalar(id), Name: name, IP: ip, Accounts: []Account{{ID: "account-1", Name: "ops", Protocol: "SSH"}}, Protocols: []Protocol{{Name: "SSH", Port: "22"}}}
}

func TestAssetLabelsSplitOnlyFirstHyphen(t *testing.T) {
	for _, tc := range []struct{ raw, id, name string }{
		{"192e0e2e10-dev-project-ragflow", "raw-id", "dev-project-ragflow"},
		{"plain", "raw-id", "plain"},
		{"-leading", "raw-id", "-leading"},
		{"trailing-", "raw-id", "trailing-"},
		{"", "raw-id", ""},
	} {
		a := labeledAsset("raw-id", tc.raw, "192.0.2.10")
		id, name := a.Labels()
		if id != tc.id || name != tc.name {
			t.Errorf("%q => %q, %q", tc.raw, id, name)
		}
		if a.Name != tc.raw || a.ID != "raw-id" {
			t.Fatal("labels mutated protocol fields")
		}
	}
}

func TestSelectAcceptsSemanticNamesAndOriginalIdentifiers(t *testing.T) {
	a := labeledAsset("raw-object-id", "192e0e2e10-dev-project-ragflow", "192.0.2.10")
	other := labeledAsset("other-id", "192e0e2e11-db-prod", "192.0.2.11")
	for _, input := range []string{"dev-project-ragflow", "DEV-PROJECT-RAGFLOW", a.Name, string(a.ID), a.IP} {
		target, err := Select([]Asset{a, other}, Selector{Target: input})
		if err != nil || target.Asset.ID != a.ID || target.Asset.Name != a.Name {
			t.Fatalf("select %q: %+v %v", input, target, err)
		}
	}
	for _, id := range []string{string(a.ID)} {
		target, err := Select([]Asset{a, other}, Selector{ID: id})
		if err != nil || target.Asset.ID != a.ID {
			t.Fatalf("configured asset_id %q: %v", id, err)
		}
	}
	if _, err := Select([]Asset{a}, Selector{Target: "ragflow"}); err == nil {
		t.Fatal("partial semantic name unexpectedly matched")
	}
	for _, s := range []Selector{{Target: "192e0e2e10"}, {Target: "192E0E2E10"}, {ID: "192e0e2e10"}} {
		if _, err := Select([]Asset{a, other}, s); err == nil {
			t.Fatal("encoded IP prefix was treated as an asset ID")
		}
	}
}

func TestSemanticNameAndIPCollisionsRequireExplicitChoice(t *testing.T) {
	a := labeledAsset("raw-1", "192e0e2e10-ragflow", "192.0.2.10")
	for _, tc := range []struct {
		other Asset
		input string
	}{
		{labeledAsset("raw-2", "192e0e2e11-ragflow", "192.0.2.11"), "ragflow"},
		{labeledAsset("raw-2", "192e0e2e10-nginx", "192.0.2.10"), "192.0.2.10"},
	} {
		assets := []Asset{a, tc.other}
		_, err := Select(assets, Selector{Target: tc.input})
		if err == nil || !strings.Contains(err.Error(), "ambiguous") || !strings.Contains(err.Error(), "raw-1") || !strings.Contains(err.Error(), "raw-2") {
			t.Fatalf("collision %q: %v", tc.input, err)
		}
		for _, input := range []string{a.Name, string(a.ID)} {
			target, err := Select(assets, Selector{Target: input})
			if err != nil || target.Asset.ID != a.ID {
				t.Fatalf("could not disambiguate with %q: %v", input, err)
			}
		}
	}
	// A server ID remains authoritative even if another semantic name matches it.
	other := labeledAsset("raw-2", "192e0e2e11-rawid", "192.0.2.11")
	a.ID = "rawid"
	target, err := Select([]Asset{a, other}, Selector{Target: "rawid"})
	if err != nil || target.Asset.ID != a.ID {
		t.Fatalf("raw ID did not take precedence: %v", err)
	}
}

func TestSelectSFTPProtocolAndMetadataFallback(t *testing.T) {
	// Asset with explicit SFTP account and explicit SFTP protocol metadata.
	a := Asset{
		ID:   "a1",
		Name: "192e0e2e10-web",
		IP:   "192.0.2.10",
		Accounts: []Account{
			{ID: "acc-ssh", Name: "ops", Protocol: "SSH"},
			{ID: "acc-sftp", Name: "ops", Protocol: "SFTP"},
		},
		Protocols: []Protocol{
			{Name: "SSH", Port: "22"},
			{Name: "SFTP", Port: "222"},
		},
	}
	target, err := Select([]Asset{a}, Selector{Target: "web", Protocol: "SFTP"})
	if err != nil || target.Account.ID != "acc-sftp" || target.Protocol.Port != "222" {
		t.Fatalf("explicit SFTP select failed: %+v %v", target, err)
	}

	// Asset with SFTP account but only SSH entry in asset.Protocols falls back to SSH port.
	b := Asset{
		ID:        "a2",
		Name:      "192e0e2e11-app",
		IP:        "192.0.2.11",
		Accounts:  []Account{{ID: "acc-sftp", Name: "ops", Protocol: "SFTP"}},
		Protocols: []Protocol{{Name: "SSH", Port: "22"}},
	}
	target, err = Select([]Asset{b}, Selector{Target: "app", Protocol: "SFTP"})
	if err != nil || target.Account.Protocol != "SFTP" || target.Protocol.Port != "22" {
		t.Fatalf("fallback SFTP select failed: %+v %v", target, err)
	}

	// Asset without SFTP account rejects SFTP selection cleanly.
	onlySSH := labeledAsset("a3", "192e0e2e12-sshonly", "192.0.2.12")
	if _, err := Select([]Asset{onlySSH}, Selector{Target: "sshonly", Protocol: "SFTP"}); err == nil || !strings.Contains(err.Error(), "SFTP") {
		t.Fatalf("expected missing SFTP account error, got %v", err)
	}
}
