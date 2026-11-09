package credential

import (
	"encoding/hex"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestLegacySessionAndIsolatedV2Storage(t *testing.T) {
	raw := `{"token":"token","user_info":{"userName":"中文","userId":17},"company_alias":"default"}`
	for _, value := range []string{raw, hex.EncodeToString([]byte(raw))} {
		s, err := DecodeSession(value)
		if err != nil || s.Token != "token" || s.UserInfo["userName"] != "中文" {
			t.Fatalf("legacy session: %v", err)
		}
	}
	keyring.MockInit()
	account := Account("https://example.com/", "alice@default")
	if err := keyring.Set("topsag-ssh-session", account, raw); err != nil {
		t.Fatal(err)
	}
	store := System{}
	value, err := store.Get(SessionService, account)
	if err != nil || value != raw {
		t.Fatal("legacy fallback failed")
	}
	if err = store.Set(SessionService, account, "v2"); err != nil {
		t.Fatal(err)
	}
	if legacy, _ := keyring.Get("topsag-ssh-session", account); legacy != raw {
		t.Fatal("v1 entry overwritten")
	}
	if value, _ = store.Get(SessionService, account); value != "v2" {
		t.Fatal("v2 entry not preferred")
	}
	if err = store.Delete(SessionService, account); err != nil {
		t.Fatal(err)
	}
	if _, err = keyring.Get("topsag-ssh-session", account); !NotFound(err) {
		t.Fatal("legacy entry not deleted")
	}
	if _, err = keyring.Get(SessionService, account); !NotFound(err) {
		t.Fatal("v2 entry not deleted")
	}
}
