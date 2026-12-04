package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"

	"github.com/Darley-Wey/topsag-cli/v2/internal/config"
	"github.com/Darley-Wey/topsag-cli/v2/internal/topsag"
)

func quoteArgument(s string) string {
	if runtime.GOOS == "windows" {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

// Always include the selected file, including when it came from an environment
// variable or a relative --config argument, so a repair changes the right file.
func (a *app) command(args ...string) string {
	return "topsag --config " + quoteArgument(a.configPath()) + " " + strings.Join(args, " ")
}

func (a *app) withGuidance(err error, guidance string) error {
	return fmt.Errorf("%w\nConfiguration: %s\n%s", err, a.configPath(), guidance)
}

func (a *app) configReadError(err error) error {
	return a.withGuidance(err, "Check this file's TOML syntax, value types, and host aliases. Locate it with:\n  "+a.command("config", "path")+
		"\nTo repair a typed setting, use config set KEY VALUE ("+config.SettingKeys+"). Invalid TOML syntax must be repaired in the file first.")
}

func (a *app) configValueError(err error, key string) error {
	example := map[string]string{"base_url": "https://bastion.example.com", "username": "alice", "ssh_port": "2222"}[key]
	return a.withGuidance(err, "Save a valid value, then retry:\n  "+a.command("config", "set", key, example)+
		"\nInspect saved settings:\n  "+a.command("config", "show"))
}

func (a *app) websiteError(err error, cfg config.Config) error {
	if err == nil || errors.Is(err, context.Canceled) {
		return err
	}
	var login *topsag.LoginError
	if errors.As(err, &login) {
		if login.Code == 5042 || login.Code == 5043 {
			return err
		}
		return a.withGuidance(err, "Check the configured username and password. To persist a corrected username:\n  "+a.command("config", "set", "username", "alice")+
			"\nIf the saved password is outdated, remove this account's local credentials and log in again:\n  "+a.command("logout")+"\n  "+a.command("login"))
	}
	var request *topsag.RequestError
	var status *topsag.HTTPStatusError
	if !errors.As(err, &request) && !errors.As(err, &status) && !errors.Is(err, topsag.ErrInvalidResponse) {
		return err
	}
	show := "Inspect website settings:\n  " + a.command("config", "show")
	setURL := a.command("config", "set", "base_url", "https://bastion.example.com")
	var cert *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	if errors.As(err, &cert) || errors.As(err, &authority) || errors.As(err, &hostname) || errors.As(err, &invalid) {
		return a.withGuidance(err, show+"\nVerify the website domain and certificate/trust chain. To correct the domain:\n  "+setURL+
			"\nOnly for a trusted self-signed deployment, certificate verification can be disabled explicitly:\n  "+a.command("config", "set", "insecure", "true"))
	}
	if request != nil && strings.Contains(strings.ToLower(request.Error()), "tls: handshake failure") {
		if !cfg.LegacyTLS {
			return a.withGuidance(err, show+"\nCheck the website TLS configuration. If this deployment requires legacy RSA/AES-GCM suites, enable compatibility explicitly:\n  "+
				a.command("config", "set", "legacy_tls", "true")+"\nThis enables RSA key exchange without forward secrecy; certificate verification remains unchanged.")
		}
		return a.withGuidance(err, show+"\nLegacy TLS compatibility is already enabled. Check the website's TLS 1.2+ cipher configuration and domain:\n  "+setURL)
	}
	if status != nil || errors.Is(err, topsag.ErrInvalidResponse) {
		return a.withGuidance(err, show+"\nCheck that base_url points to the TopSAG website/API, and that the website service is available. To persist a corrected domain:\n  "+setURL)
	}
	return a.withGuidance(err, show+"\nCheck the website domain, port, DNS, and network/VPN connectivity. To persist a corrected address:\n  "+setURL)
}

func (a *app) sshError(err error) error {
	if err == nil || errors.Is(err, context.Canceled) {
		return err
	}
	var dial *net.OpError
	if errors.As(err, &dial) && dial.Op == "dial" {
		return a.withGuidance(err, "The website/API step succeeded; the SSH endpoint could not be reached. Check its network access and SSH port. To persist the correct SSH port:\n  "+
			a.command("config", "set", "ssh_port", "2222"))
	}
	return err
}
