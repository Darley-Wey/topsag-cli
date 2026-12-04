package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Darley-Wey/topsag-cli/v2/internal/logging"
	"github.com/pelletier/go-toml/v2"
)

type Host struct {
	Name         string `toml:"name"`
	AssetName    string `toml:"asset_name,omitempty"`
	AssetID      string `toml:"asset_id,omitempty"`
	AssetIndex   *int   `toml:"asset_index,omitempty"`
	Account      string `toml:"account,omitempty"`
	AccountIndex *int   `toml:"account_index,omitempty"`
	Protocol     string `toml:"protocol,omitempty"`
}

type Config struct {
	BaseURL    string `toml:"base_url"`
	Username   string `toml:"username"`
	Insecure   bool   `toml:"insecure"`
	LegacyTLS  bool   `toml:"legacy_tls,omitempty"`
	Language   string `toml:"language"`
	SSHPort    int    `toml:"ssh_port,omitempty"`
	LogLevel   string `toml:"log_level,omitempty"`
	LogFormat  string `toml:"log_format,omitempty"`
	LogDir     string `toml:"log_dir,omitempty"`
	LogMaxDays int    `toml:"log_max_days"`
	Hosts      []Host `toml:"hosts,omitempty"`
}

func DefaultPath() string {
	if path := os.Getenv("TOPSAG_CONFIG"); path != "" {
		return ExpandPath(path)
	}
	return filepath.Join(defaultConfigDir(), "topsag-cli", "config.toml")
}

// KnownHostsPaths returns the trust file beside the config and, for the
// standard config location, the previous release's trust file.
func KnownHostsPaths(configPath, explicitPath string) (primary, legacy string) {
	if explicitPath != "" {
		return ExpandPath(explicitPath), ""
	}
	base := defaultConfigDir()
	dir := filepath.Dir(ExpandPath(configPath))
	primary = filepath.Join(dir, "known_hosts")
	if previous := os.Getenv("TOPSAG_SSH_CONFIG"); previous != "" {
		if oldPath := filepath.Join(filepath.Dir(ExpandPath(previous)), "known_hosts"); oldPath != primary {
			return primary, oldPath
		}
	}
	if dir != filepath.Join(base, "topsag-cli") {
		return primary, ""
	}
	legacy = filepath.Join(base, "topsag-ssh", "known_hosts")
	return primary, legacy
}

func defaultConfigDir() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".config")
	}
	return dir
}

func ExpandPath(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		if path == "~" {
			return home
		}
		return filepath.Join(home, strings.TrimPrefix(path, "~/"))
	}
	return path
}

// Load allows a missing file so login and explicit connection flags work on first use.
func Load(path string) (Config, error) {
	c := Defaults()
	var err error
	if err = readConfig(path, &c); err != nil {
		return c, err
	}
	if err = validateHosts(c); err != nil {
		return c, err
	}
	if err = validateLogSettings(&c); err != nil {
		return c, err
	}
	return c, nil
}

// LoadAccount ignores settings unrelated to identifying a keyring account.
func LoadAccount(path string) (string, string, error) {
	var account struct {
		BaseURL  string `toml:"base_url"`
		Username string `toml:"username"`
	}
	err := readConfig(path, &account)
	return account.BaseURL, account.Username, err
}

func readConfig(path string, dst any) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := toml.Unmarshal(b, dst); err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	return nil
}

func Defaults() Config {
	return Config{
		Language:   "zh-cn",
		SSHPort:    2222,
		LogLevel:   logging.DefaultLevel,
		LogFormat:  logging.DefaultFormat,
		LogMaxDays: logging.DefaultMaxDays,
	}
}

func validateLogSettings(c *Config) error {
	if strings.TrimSpace(c.LogLevel) == "" {
		c.LogLevel = logging.DefaultLevel
	} else {
		norm, err := logging.NormalizeLevel(c.LogLevel)
		if err != nil {
			return err
		}
		c.LogLevel = norm
	}
	if strings.TrimSpace(c.LogFormat) == "" {
		c.LogFormat = logging.DefaultFormat
	} else {
		norm, err := logging.NormalizeFormat(c.LogFormat)
		if err != nil {
			return err
		}
		c.LogFormat = norm
	}
	if strings.ContainsAny(c.LogDir, "\r\n\t\x00") {
		return errors.New("log_dir must not contain control characters")
	}
	c.LogDir = strings.TrimSpace(c.LogDir)
	if c.LogMaxDays < 0 || c.LogMaxDays > logging.MaxDaysLimit {
		return fmt.Errorf("log_max_days must be between 0 and %d", logging.MaxDaysLimit)
	}
	return nil
}

func validateHosts(c Config) error {
	seen := map[string]bool{}
	for _, h := range c.Hosts {
		if h.Name == "" || seen[h.Name] {
			return fmt.Errorf("empty or duplicate host alias %q", h.Name)
		}
		seen[h.Name] = true
		if (h.AssetIndex != nil && *h.AssetIndex < 0) || (h.AccountIndex != nil && *h.AccountIndex < 0) {
			return fmt.Errorf("negative index in host %q", h.Name)
		}
	}
	return nil
}

func NormalizeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("bastion URL is required; run topsag login or use --url")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", errors.New("invalid bastion URL (expected https://host[:port])")
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return "", errors.New("bastion URL port must be between 1 and 65535")
		}
	}
	// Existing configurations may contain a web-console route.
	u.Path, u.RawPath, u.RawQuery, u.Fragment = "", "", "", ""
	return strings.TrimRight(u.String(), "/"), nil
}

func NormalizeUsername(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("username is required; run topsag login or use --username")
	}
	if !strings.Contains(s, "@") {
		s += "@default"
	}
	parts := strings.SplitN(s, "@", 2)
	if parts[0] == "" || parts[1] == "" {
		return "", errors.New("invalid username")
	}
	return s, nil
}

func Save(path string, c Config) error {
	b, err := toml.Marshal(c)
	if err != nil {
		return err
	}
	return WritePrivate(path, b)
}

// WritePrivate replaces one tool-owned file atomically; it never updates shell or SSH configuration.
func WritePrivate(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".topsag-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
