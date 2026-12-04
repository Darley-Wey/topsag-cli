package credential

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
	"github.com/zalando/go-keyring"
)

const PasswordService = "topsag-cli-password"
const SessionService = "topsag-cli-session"

type Store interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}

type System struct{}

func (System) Get(service, account string) (string, error) {
	return keyring.Get(service, account)
}
func (System) Set(service, account, value string) error {
	return keyring.Set(service, account, value)
}
func (System) Delete(service, account string) error {
	if err := keyring.Delete(service, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}

// ClearLogin removes current and legacy keys for the same bastion account.
func ClearLogin(store Store, account string) error {
	var failures []error
	for _, service := range []string{
		SessionService, PasswordService,
		"topsag-ssh-v2-session", "topsag-ssh-v2-password",
		"topsag-ssh-session", "topsag-ssh-password",
	} {
		if err := store.Delete(service, account); err != nil && !NotFound(err) {
			failures = append(failures, fmt.Errorf("could not delete %s from the credential store", service))
		}
	}
	return errors.Join(failures...)
}

func NotFound(err error) bool { return errors.Is(err, keyring.ErrNotFound) }
func Account(baseURL, username string) string {
	return strings.TrimRight(baseURL, "/") + "|" + username
}

func DecodeSession(raw string) (topsag.Session, error) {
	// The legacy macOS security command hex-encodes some non-ASCII values.
	if !strings.HasPrefix(raw, "{") {
		if b, err := hex.DecodeString(raw); err == nil {
			raw = string(b)
		}
	}
	var s topsag.Session
	dec := json.NewDecoder(bytes.NewBufferString(raw))
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil {
		return s, errors.New("invalid cached session")
	}
	if s.Token == "" || s.CompanyAlias == "" || s.UserInfo["userId"] == nil || s.UserInfo["userName"] == nil {
		return s, errors.New("incomplete cached session")
	}
	return s, nil
}
