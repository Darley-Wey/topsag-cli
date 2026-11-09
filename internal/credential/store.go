package credential

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Darley-Wey/topsag-ssh/v2/internal/topsag"
	"github.com/zalando/go-keyring"
)

// v2 has its own entries: go-keyring's encoding must not corrupt v1's raw values.
const PasswordService = "topsag-ssh-v2-password"
const SessionService = "topsag-ssh-v2-session"

type Store interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}

type System struct{}

func (System) Get(service, account string) (string, error) {
	value, err := keyring.Get(service, account)
	if errors.Is(err, keyring.ErrNotFound) {
		return keyring.Get(strings.Replace(service, "-v2-", "-", 1), account)
	}
	return value, err
}
func (System) Set(service, account, value string) error { return keyring.Set(service, account, value) }
func (System) Delete(service, account string) error {
	var failures []error
	for _, name := range []string{service, strings.Replace(service, "-v2-", "-", 1)} {
		if err := keyring.Delete(name, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			failures = append(failures, err)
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
