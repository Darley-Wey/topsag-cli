package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/credential"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"github.com/spf13/cobra"
)

type fakeStore struct {
	writes, deletes int
	deleted         map[string]string
}

func (s *fakeStore) Get(_, _ string) (string, error) { return "", nil }
func (s *fakeStore) Set(_, _, _ string) error        { s.writes++; return nil }
func (s *fakeStore) Delete(service, account string) error {
	s.deletes++
	if s.deleted == nil {
		s.deleted = make(map[string]string)
	}
	s.deleted[service] = account
	return nil
}

func TestFailedLoginPreservesConfigAndCredentials(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "imgCodeStatus") {
			fmt.Fprint(w, `{"status":200,"data":false}`)
		} else {
			fmt.Fprint(w, `{"status":5040}`)
		}
	}))
	defer s.Close()
	p := filepath.Join(t.TempDir(), "config.toml")
	before := "base_url = 'https://old.example'\nusername = 'alice'\n[[hosts]]\nname = 'web'\nasset_index = 0\n"
	os.WriteFile(p, []byte(before), 0600)
	t.Setenv("TOPSAG_PASSWORD", "secret")
	store := &fakeStore{}
	a := &app{path: p, url: s.URL, username: "alice", store: store, timeout: time.Second}
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(&bytes.Buffer{})
	if err := a.login(cmd, nil); err == nil {
		t.Fatal("login unexpectedly succeeded")
	}
	after, _ := os.ReadFile(p)
	if string(after) != before || store.writes != 0 {
		t.Fatal("failed login mutated saved state")
	}
}

func TestExpiredCacheReauthenticatesOnce(t *testing.T) {
	logins, lists := 0, 0
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/mgt/login/imgCodeStatus":
			fmt.Fprint(w, `{"status":200,"data":false}`)
		case "/mgt/login/userNameAndPwdAuth":
			logins++
			info := topsag.Encrypt(`{"userName":"alice","userId":"id","companyAlias":"default"}`)
			fmt.Fprintf(w, `{"status":200,"data":{"token":"fresh","userInfo":%q}}`, info)
		case "/mgt/asset/listOfOperational":
			lists++
			if lists == 1 {
				fmt.Fprint(w, `{"status":5008}`)
			} else {
				fmt.Fprint(w, `{"status":200,"data":{"list":[]}}`)
			}
		}
	}))
	defer s.Close()
	t.Setenv("TOPSAG_PASSWORD", "secret")
	a := &app{noStore: true, timeout: time.Second}
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	cmd.SetErr(&bytes.Buffer{})
	c := topsag.NewClient(s.URL, false, time.Second)
	defer c.Close()
	c.SetSession(topsag.Session{Token: "stale"})
	_, err := a.assets(cmd, c, config.Config{BaseURL: s.URL, Username: "alice@default", Language: "zh-cn"}, true)
	if err != nil || logins != 1 || lists != 2 {
		t.Fatalf("logins=%d lists=%d err=%v", logins, lists, err)
	}
}

func TestCLIValidationAndSafeAssetOutput(t *testing.T) {
	for _, args := range [][]string{{"exec", "web", "echo hi"}, {"exec", "web", "--", "echo", "hi"}, {"exec", "web", "--tty", "--no-tty", "--", "true"}, {"assets", "--insecure", "--verify-tls"}, {"assets", "--no-captcha-auto"}} {
		cmd := New("test")
		cmd.SetArgs(args)
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("invalid args accepted: %v", args)
		}
	}
	var item topsag.Asset
	json.Unmarshal([]byte(`{"assetName":"web\u001b[31m","assetIp":"192.0.2.1","password":"secret","account":[{"account":"ops","password":"secret","protocol":"SSH"}]}`), &item)
	for _, asJSON := range []bool{true, false} {
		var out bytes.Buffer
		printAssets(&out, []topsag.Asset{item}, asJSON)
		if strings.Contains(out.String(), "secret") || strings.ContainsRune(out.String(), '\x1b') {
			t.Fatal("unsafe asset output")
		}
	}
	c := New("test")
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetArgs([]string{"--version"})
	if err := c.Execute(); err != nil || !strings.Contains(out.String(), "test") {
		t.Fatal("version failed")
	}
	var e *ExitError
	if !errors.As(&ExitError{Code: 23}, &e) || e.Code != 23 {
		t.Fatal("exit error")
	}
}

func TestLegacySelectorHonorsExplicitAccount(t *testing.T) {
	i := 1
	c := config.Config{Hosts: []config.Host{{Name: "web", AssetIndex: &i, AccountIndex: &i, Protocol: "SSH"}}}
	s, err := selector(c, "web", "ops")
	if err != nil || s.Index == nil || *s.Index != 1 || s.Account != "ops" || s.AccountIndex != nil {
		t.Fatalf("selector: %+v %v", s, err)
	}
}

func TestDisplayedAssetIdentifiersSelectTheSameAsset(t *testing.T) {
	a := topsag.Asset{ID: "long-original-id", Name: "192e0e2e10-dev-project-ragflow", IP: "192.0.2.10", Accounts: []topsag.Account{{Name: "ops", Protocol: "SSH"}}, Protocols: []topsag.Protocol{{Name: "SSH", Port: "22"}}}
	var table, data bytes.Buffer
	if err := printAssets(&table, []topsag.Asset{a}, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(table.String(), "INDEX") || strings.Contains(table.String(), "192e0e2e10") || !strings.Contains(table.String(), "dev-project-ragflow") || !strings.Contains(table.String(), string(a.ID)) || strings.Contains(table.String(), a.Name) {
		t.Fatalf("unexpected table: %s", table.String())
	}
	if err := printAssets(&data, []topsag.Asset{a}, true); err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		ID, Name, IP string
		RawID        string `json:"raw_id"`
		AssetName    string `json:"asset_name"`
	}
	if err := json.Unmarshal(data.Bytes(), &rows); err != nil || len(rows) != 1 {
		t.Fatalf("JSON: %s %v", data.String(), err)
	}
	r := rows[0]
	if r.ID != string(a.ID) || r.Name != "dev-project-ragflow" || r.RawID != string(a.ID) || r.AssetName != a.Name {
		t.Fatalf("unexpected JSON fields: %+v", r)
	}
	for _, input := range []string{r.ID, r.Name, r.IP, r.RawID, r.AssetName} {
		selection, err := selector(config.Config{}, input, "")
		if err != nil {
			t.Fatal(err)
		}
		target, err := topsag.Select([]topsag.Asset{a}, selection)
		if err != nil || target.Asset.ID != a.ID {
			t.Fatalf("listed selector %q: %v", input, err)
		}
	}
	for _, h := range []config.Host{{Name: "saved", AssetID: r.ID}, {Name: "saved", AssetName: r.Name}, {Name: "saved", AssetID: r.RawID}, {Name: "saved", AssetName: r.AssetName}} {
		selection, err := selector(config.Config{Hosts: []config.Host{h}}, "saved", "")
		if err != nil {
			t.Fatal(err)
		}
		target, err := topsag.Select([]topsag.Asset{a}, selection)
		if err != nil || target.Asset.ID != a.ID {
			t.Fatalf("saved alias %+v: %v", h, err)
		}
	}
}

func TestLogoutStillClearsCredentialsWithInvalidLogConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	raw := "base_url = 'https://example.com'\nusername = 'alice'\nlog_format = 'invalid'\n"
	if err := os.WriteFile(p, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{}
	a := &app{path: p, store: store, timeout: time.Second, logFile: filepath.Join(p, "log")}
	cmd := &cobra.Command{Use: "logout"}
	cmd.SetContext(context.Background())
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := a.wrapRunE(a.logout)(cmd, nil); err != nil {
		t.Fatal(err)
	}
	if store.deletes != 6 {
		t.Fatalf("credential deletions = %d, want 6", store.deletes)
	}
}

func TestLogoutIgnoresInvalidLogSettings(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.toml")
	contents := "base_url = 'https://example.test'\nusername = 'alice'\nlog_level = 123\n"
	if err := os.WriteFile(p, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	store := &fakeStore{}
	a := &app{path: p, timeout: time.Second, store: store}
	cmd := &cobra.Command{Use: "logout"}
	cmd.SetOut(&bytes.Buffer{})
	if err := a.logout(cmd, nil); err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{credential.PasswordService, credential.SessionService} {
		if got := store.deleted[service]; got != "https://example.test|alice@default" {
			t.Fatalf("deleted %s for account %q", service, got)
		}
	}
	if _, err := a.prepare(&cobra.Command{Use: "assets"}, false); err == nil {
		t.Fatal("normal config loading accepted invalid logging settings")
	}
}
