package cli

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
)

func TestWebsiteGuidanceIsSpecificAndKeepsErrorCause(t *testing.T) {
	a := &app{path: filepath.Join(t.TempDir(), "custom config.toml")}
	for _, tc := range []struct {
		name           string
		cause          error
		want, unwanted string
	}{
		{"dns", &net.DNSError{Err: "no such host", Name: "bad.example"}, "config set base_url", "config set insecure"},
		{"certificate", x509.UnknownAuthorityError{}, "certificate/trust chain", "config set legacy_tls"},
		{"tls", errors.New("remote error: tls: handshake failure"), "config set legacy_tls true", "config set insecure"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := &topsag.RequestError{Err: tc.cause}
			err := a.websiteError(cause, config.Config{})
			if !errors.Is(err, tc.cause) || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), tc.unwanted) || !strings.Contains(err.Error(), a.configPath()) {
				t.Fatalf("bad guidance: %v", err)
			}
		})
	}
	err := a.websiteError(&topsag.RequestError{Err: errors.New("tls: handshake failure")}, config.Config{LegacyTLS: true})
	if !strings.Contains(err.Error(), "already enabled") || strings.Contains(err.Error(), "config set legacy_tls true") {
		t.Fatal(err)
	}
	for _, cause := range []error{context.Canceled, errors.New("TopSAG login failed (status 5040)")} {
		if err := a.websiteError(cause, config.Config{}); err != cause {
			t.Fatal("unrelated error got website configuration advice")
		}
	}
	login := &topsag.LoginError{Code: 5040}
	err = a.websiteError(login, config.Config{})
	if !errors.Is(err, login) || !strings.Contains(err.Error(), "config set username") || strings.Contains(err.Error(), "legacy_tls") {
		t.Fatal(err)
	}
	extraStep := &topsag.LoginError{Code: 5042}
	if a.websiteError(extraStep, config.Config{}) != extraStep {
		t.Fatal("additional authentication got password-reset advice")
	}
}

func TestActualWebsiteFailureOffersRepairWithoutWriting(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "wrong website", http.StatusNotFound) }))
	defer s.Close()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := config.Save(path, config.Config{BaseURL: s.URL, Username: "alice", SSHPort: 2222, Language: "zh-cn"}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	t.Setenv("TOPSAG_PASSWORD", "test-password")
	out, _, err := runCLI("--config", path, "--no-store", "assets")
	if err == nil || out != "" || !strings.Contains(err.Error(), "config set base_url") || !strings.Contains(err.Error(), path) {
		t.Fatalf("website error: %q %v", out, err)
	}
	var status *topsag.HTTPStatusError
	if !errors.As(err, &status) || status.Code != 404 {
		t.Fatal("original HTTP error lost")
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("failure wrote settings")
	}
}

func TestSSHFailureDoesNotOfferWebsiteTLSChanges(t *testing.T) {
	a := &app{path: filepath.Join(t.TempDir(), "config.toml")}
	cause := fmt.Errorf("SSH dial: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")})
	err := &ExitError{Code: 255, Err: a.sshError(cause)}
	if !strings.Contains(err.Error(), "config set ssh_port") || strings.Contains(err.Error(), "legacy_tls") || !errors.Is(err, cause) || err.Code != 255 {
		t.Fatal(err)
	}
}
