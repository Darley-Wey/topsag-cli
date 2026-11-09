package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const SettingKeys = "base_url (url/domain), username, insecure, legacy_tls, language, ssh_port"

func SettingKey(key string) (string, error) {
	key = strings.ReplaceAll(strings.ToLower(strings.TrimSpace(key)), "-", "_")
	switch key {
	case "url", "domain":
		return "base_url", nil
	case "base_url", "username", "insecure", "legacy_tls", "language", "ssh_port":
		return key, nil
	default:
		return "", fmt.Errorf("unknown setting %q; supported settings: %s", key, SettingKeys)
	}
}

func Settings(c Config) map[string]any {
	return map[string]any{
		"base_url": c.BaseURL, "username": c.Username, "insecure": c.Insecure,
		"legacy_tls": c.LegacyTLS, "language": c.Language, "ssh_port": c.SSHPort,
	}
}

func settingValue(key, text string) (any, error) {
	switch key {
	case "base_url":
		return NormalizeURL(text)
	case "username":
		return NormalizeUsername(text)
	case "insecure", "legacy_tls":
		if text != "true" && text != "false" {
			return nil, fmt.Errorf("%s must be true or false", key)
		}
		return text == "true", nil
	case "ssh_port":
		port, err := strconv.Atoi(text)
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New("ssh_port must be between 1 and 65535")
		}
		return port, nil
	case "language":
		text = strings.TrimSpace(text)
		if text == "" || strings.ContainsAny(text, "\r\n\t") {
			return nil, errors.New("language must be a nonempty language code")
		}
		return text, nil
	default:
		return nil, errors.New("unsupported setting")
	}
}

// Set updates a single known setting without authenticating or touching credentials.
// Decode into a generic document first so an incorrectly typed setting can be repaired.
// Unrelated settings and host tables survive; comments and formatting may change.
func Set(path, key, text string) (string, any, error) {
	key, err := SettingKey(key)
	if err != nil {
		return "", nil, err
	}
	value, err := settingValue(key, text)
	if err != nil {
		return key, nil, err
	}
	document := map[string]any{}
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return key, nil, err
	}
	if err == nil {
		if err = toml.Unmarshal(b, &document); err != nil {
			return key, nil, fmt.Errorf("cannot parse configuration; repair TOML syntax in %q before using config set: %w", path, err)
		}
	}
	document[key] = value
	b, err = toml.Marshal(document)
	if err != nil {
		return key, nil, err
	}
	cfg := Defaults()
	if err = toml.Unmarshal(b, &cfg); err != nil {
		return key, nil, fmt.Errorf("another configuration value has an invalid type; no changes saved: %w", err)
	}
	if err = validateHosts(cfg); err != nil {
		return key, nil, err
	}
	if err = WritePrivate(path, b); err != nil {
		return key, nil, err
	}
	return key, value, nil
}
