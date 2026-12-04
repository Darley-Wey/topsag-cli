package topsag

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Scalar accepts identifiers and flags returned as either JSON strings or numbers.
type Scalar string

func (s *Scalar) UnmarshalJSON(b []byte) error {
	if bytes.Equal(b, []byte("null")) {
		*s = ""
		return nil
	}
	if len(b) > 0 && b[0] == '"' {
		var text string
		if err := json.Unmarshal(b, &text); err != nil {
			return err
		}
		*s = Scalar(text)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	*s = Scalar(n.String())
	return nil
}

type Session struct {
	Token        string         `json:"token"`
	UserInfo     map[string]any `json:"user_info"`
	CompanyAlias string         `json:"company_alias"`
}

type Account struct {
	ID       Scalar `json:"_id"`
	Name     string `json:"account"`
	Protocol string `json:"protocol"`
	AuthType Scalar `json:"authType"`
	SSOType  Scalar `json:"ssoType"`
}
type Protocol struct {
	Name string `json:"name"`
	Port Scalar `json:"port"`
}
type Asset struct {
	ID        Scalar     `json:"_id"`
	Name      string     `json:"assetName"`
	IP        string     `json:"assetIp"`
	Accounts  []Account  `json:"account"`
	Protocols []Protocol `json:"protocols"`
}

// Labels preserves the original API ID and exposes everything after the first
// hyphen as the readable name. The original name remains intact for SSO requests.
func (a Asset) Labels() (id, name string) {
	prefix, suffix, ok := strings.Cut(a.Name, "-")
	if ok && prefix != "" && suffix != "" {
		return string(a.ID), suffix
	}
	return string(a.ID), a.Name
}

type Selector struct {
	Target       string
	ID           string
	Index        *int
	Account      string
	AccountIndex *int
	Protocol     string
}
type Target struct {
	Asset    Asset
	Account  Account
	Protocol Protocol
}
type Connection struct {
	Host     string
	Port     int
	User     string
	Password string
}

func Select(assets []Asset, s Selector) (Target, error) {
	var matches []Asset
	// The API ID remains authoritative if a semantic name or IP is shared by
	// multiple assets, or if another asset's name happens to match an ID.
	needle := s.Target
	if s.ID != "" {
		needle = s.ID
	}
	rawID := false
	if needle != "" {
		for _, a := range assets {
			if string(a.ID) == needle {
				rawID = true
				break
			}
		}
	}
	for i, a := range assets {
		match := false
		_, name := a.Labels()
		switch {
		case rawID:
			match = string(a.ID) == needle
		case s.ID != "":
			match = string(a.ID) == s.ID
		case s.Target != "":
			match = strings.EqualFold(name, s.Target) || strings.EqualFold(a.Name, s.Target) || a.IP == s.Target
		case s.Index != nil:
			match = i == *s.Index
		}
		if match {
			matches = append(matches, a)
		}
	}
	if len(matches) == 0 {
		return Target{}, errors.New("no asset matched; use topsag assets and an exact name, IP, original asset ID, or configured alias")
	}
	if len(matches) != 1 {
		var detail strings.Builder
		fmt.Fprintf(&detail, "asset identifier %q is ambiguous; use a unique full asset name or ID from topsag assets:", needle)
		for _, a := range matches[:min(len(matches), 5)] {
			fmt.Fprintf(&detail, "\n  %q (id=%q)", a.Name, a.ID)
		}
		if len(matches) > 5 {
			fmt.Fprintf(&detail, "\n  ... and %d more", len(matches)-5)
		}
		return Target{}, errors.New(detail.String())
	}
	a := matches[0]
	wantProto := strings.ToUpper(strings.TrimSpace(s.Protocol))
	if wantProto == "" {
		wantProto = "SSH"
	}
	var accounts []Account
	for i, account := range a.Accounts {
		if !strings.EqualFold(account.Protocol, wantProto) {
			continue
		}
		if s.Account != "" && account.Name != s.Account {
			continue
		}
		if s.Account == "" && s.AccountIndex != nil && i != *s.AccountIndex {
			continue
		}
		accounts = append(accounts, account)
	}
	if len(accounts) == 0 {
		return Target{}, fmt.Errorf("no matching authorized %s account", wantProto)
	}
	if len(accounts) != 1 {
		return Target{}, fmt.Errorf("multiple %s accounts; select one with --account or account_index in config", wantProto)
	}
	account := accounts[0]
	if account.AuthType == "1" {
		return Target{}, errors.New("this account requires the web console; local-client SSO is disabled")
	}
	if p, ok, err := selectProtocol(a.Protocols, wantProto); err != nil {
		return Target{}, err
	} else if ok {
		return Target{a, account, p}, nil
	}
	// Some TopSAG deployments expose SFTP accounts while only listing SSH in asset.protocols.
	if wantProto == "SFTP" {
		if p, ok, err := selectProtocol(a.Protocols, "SSH"); err != nil {
			return Target{}, err
		} else if ok {
			return Target{a, account, p}, nil
		}
	}
	return Target{}, fmt.Errorf("asset is missing %s protocol metadata", wantProto)
}

func selectProtocol(protocols []Protocol, want string) (Protocol, bool, error) {
	for _, p := range protocols {
		if strings.EqualFold(p.Name, want) {
			port, err := strconv.Atoi(string(p.Port))
			if err != nil || port < 1 || port > 65535 {
				return Protocol{}, false, fmt.Errorf("asset has invalid %s port %q", want, p.Port)
			}
			return p, true, nil
		}
	}
	return Protocol{}, false, nil
}
