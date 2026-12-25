package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// RuleItem represents a single Clash-style routing rule.
type RuleItem struct {
	Type    string `json:"type"`                 // DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD, IP-CIDR, IP-CIDR6, GEOIP
	Payload string `json:"payload"`              // e.g. openai.com, 1.2.3.0/24, CN
	Target  string `json:"target"`               // PROXY, DIRECT, REJECT, or specific node name / group
	NoRes   bool   `json:"no_resolve,omitempty"` // skip DNS resolution for IP-CIDR/GEOIP
}

// DesktopSettings stores desktop-only preferences (system proxy, built-in router, rule presets).
type DesktopSettings struct {
	KCPBinaryPath string     `json:"kcp_binary_path"`
	KCPConfigPath string     `json:"kcp_config_path"`
	MixedPort     int        `json:"mixed_port"`
	AllowLAN      bool       `json:"allow_lan"`
	Mode          string     `json:"mode"`          // rule | global | direct
	SelectedNode  string     `json:"selected_node"` // node name or "auto"
	SystemProxy   bool       `json:"system_proxy"`  // Windows HKCU system proxy toggle
	ProxyBypass   string     `json:"proxy_bypass"`
	RulePreset    string     `json:"rule_preset"`   // bypass-cn | global-proxy | custom-only | direct-all
	CustomRules   []RuleItem `json:"custom_rules"`
	DelayTestURL  string     `json:"delay_test_url"`
	AutoStartCore bool       `json:"auto_start_core"`
}

func DefaultDesktopSettings(dataDir string) DesktopSettings {
	return DesktopSettings{
		KCPConfigPath: filepath.Join(dataDir, "client.yaml"),
		MixedPort:     7897,
		AllowLAN:      false,
		Mode:          "rule",
		SelectedNode:  "auto",
		SystemProxy:   false,
		ProxyBypass:   "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>",
		RulePreset:    "bypass-cn",
		CustomRules:   []RuleItem{},
		DelayTestURL:  "http://cp.cloudflare.com/generate_204",
		AutoStartCore: true,
	}
}

func (s *DesktopSettings) Normalize(dataDir string) {
	def := DefaultDesktopSettings(dataDir)
	if s.KCPConfigPath == "" {
		s.KCPConfigPath = def.KCPConfigPath
	}
	if s.MixedPort <= 0 || s.MixedPort > 65535 {
		s.MixedPort = def.MixedPort
	}
	switch strings.ToLower(strings.TrimSpace(s.Mode)) {
	case "rule", "global", "direct":
		s.Mode = strings.ToLower(strings.TrimSpace(s.Mode))
	default:
		s.Mode = "rule"
	}
	if strings.TrimSpace(s.SelectedNode) == "" {
		s.SelectedNode = "auto"
	}
	switch strings.ToLower(strings.TrimSpace(s.RulePreset)) {
	case "bypass-cn", "global-proxy", "custom-only", "direct-all":
		s.RulePreset = strings.ToLower(strings.TrimSpace(s.RulePreset))
	default:
		s.RulePreset = "bypass-cn"
	}
	if strings.TrimSpace(s.ProxyBypass) == "" {
		s.ProxyBypass = def.ProxyBypass
	}
	if strings.TrimSpace(s.DelayTestURL) == "" {
		s.DelayTestURL = def.DelayTestURL
	}
	if s.CustomRules == nil {
		s.CustomRules = []RuleItem{}
	}
}

func LoadDesktopSettings(dataDir string) (DesktopSettings, error) {
	path := filepath.Join(dataDir, "app.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultDesktopSettings(dataDir), nil
		}
		return DesktopSettings{}, err
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var s DesktopSettings
	if err := json.Unmarshal(data, &s); err != nil {
		return DefaultDesktopSettings(dataDir), err
	}
	s.Normalize(dataDir)
	return s, nil
}

func SaveDesktopSettings(dataDir string, s DesktopSettings) error {
	s.Normalize(dataDir)
	if err := os.MkdirAll(dataDir, 0755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(dataDir, "app.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
