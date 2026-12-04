package credential

import (
	"encoding/hex"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestSessionDecodingAndKeyringStorage(t *testing.T) {
	raw := `{"token":"token","user_info":{"userName":"中文","userId":17},"company_alias":"default"}`
	for _, value := range []string{raw, hex.EncodeToString([]byte(raw))} {
		s, err := DecodeSession(value)
		if err != nil || s.Token != "token" || s.UserInfo["userName"] != "中文" {
			t.Fatalf("decode session: %v", err)
		}
	}
	keyring.MockInit()
	account := Account("https://example.com/", "alice@default")
	store := System{}
	if _, err := store.Get(SessionService, account); !NotFound(err) {
		t.Fatalf("expected not found, got %v", err)
	}
	if err := store.Set(SessionService, account, raw); err != nil {
		t.Fatal(err)
	}
	value, err := store.Get(SessionService, account)
	if err != nil || value != raw {
		t.Fatalf("get stored session: %q %v", value, err)
	}
	if err = store.Delete(SessionService, account); err != nil {
		t.Fatal(err)
	}
	if _, err = keyring.Get(SessionService, account); !NotFound(err) {
		t.Fatal("session entry not deleted")
	}
	// Deleting a missing entry should be idempotent.
	if err = store.Delete(SessionService, account); err != nil {
		t.Fatalf("delete missing entry failed: %v", err)
	}
}

func TestClearLoginRemovesLegacyEntriesForOnlyThatAccount(t *testing.T) {
	keyring.MockInit()
	store := System{}
	services := []string{
		PasswordService, SessionService,
		"topsag-ssh-v2-password", "topsag-ssh-v2-session",
		"topsag-ssh-password", "topsag-ssh-session",
	}
	for _, service := range services {
		for _, account := range []string{"bastion|alice", "bastion|bob"} {
			if err := store.Set(service, account, "test-value"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := ClearLogin(store, "bastion|alice"); err != nil {
		t.Fatal(err)
	}
	for _, service := range services {
		if _, err := store.Get(service, "bastion|alice"); !NotFound(err) {
			t.Fatalf("%s: Alice's entry should be removed, got %v", service, err)
		}
		if value, err := store.Get(service, "bastion|bob"); value != "test-value" || err != nil {
			t.Fatalf("%s: Bob's entry changed, got %q, %v", service, value, err)
		}
	}
}
