package config

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestStripeConnsYAMLAndJSONRoundTrip(t *testing.T) {
	var cfg KCPConfig
	in := `
mode: client
psk: "0123456789abcdef"
stripe_conns: auto
tls:
  enabled: false
  fingerprint: firefox
kcp:
  mode: brutal
  mtu: 1350
  data_shards: 10
  parity_shards: 3
  auto_fec: true
  fec_memory_path: none
  auto_tune: true
  bandwidth_mbps: 600
  max_bandwidth_mbps: 2500
  brutal_burst_kb: 64
endpoints:
  - name: jp
    server_addr: jp.example.com
    stripe_conns: 3
    tls:
      enabled: true
      sni: www.microsoft.com
      fingerprint: safari
    kcp:
      bandwidth_mbps: 700
      max_bandwidth_mbps: 1000
    http:
      listen: 127.0.0.1:10821
`
	if err := yaml.Unmarshal([]byte(in), &cfg); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	cfg.Normalize()
	if err := cfg.Validate(true); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.StripeConns != 0 {
		t.Fatalf("expected top-level stripe_conns=0(auto), got %d", cfg.StripeConns)
	}
	if cfg.TLS.Enabled {
		t.Fatalf("expected top-level tls.enabled=false to be preserved")
	}
	if cfg.KCP.SndWnd != 8192 || cfg.KCP.RcvWnd != 8192 {
		t.Fatalf("expected default brutal window 8192 for bandwidth_mbps=600, got %d/%d", cfg.KCP.SndWnd, cfg.KCP.RcvWnd)
	}
	if cfg.KCP.FECMemoryPath != "none" || cfg.KCP.MaxBandwidthMbps != 2500 {
		t.Fatalf("expected fec_memory_path=none and max_bandwidth_mbps=2500, got %q / %d", cfg.KCP.FECMemoryPath, cfg.KCP.MaxBandwidthMbps)
	}
	if cfg.Endpoints[0].StripeConns == nil || *cfg.Endpoints[0].StripeConns != 3 {
		t.Fatalf("expected endpoint stripe_conns=3, got %v", cfg.Endpoints[0].StripeConns)
	}

	// JSON round-trip (as sent by WebUI)
	jb, err := json.Marshal(&cfg)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var fromJSON KCPConfig
	if err := json.Unmarshal(jb, &fromJSON); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if fromJSON.StripeConns != 0 || fromJSON.Endpoints[0].StripeConns == nil || *fromJSON.Endpoints[0].StripeConns != 3 {
		t.Fatalf("stripe_conns mismatch after JSON round-trip: top=%d ep=%v", fromJSON.StripeConns, fromJSON.Endpoints[0].StripeConns)
	}

	// Save & reload YAML
	p := filepath.Join(t.TempDir(), "client.yaml")
	saved, err := SaveKCPConfig(p, fromJSON)
	if err != nil {
		t.Fatalf("SaveKCPConfig: %v", err)
	}
	if !strings.Contains(string(saved), "stripe_conns: auto") {
		t.Fatalf("expected stripe_conns: auto in saved YAML:\n%s", string(saved))
	}
	if !strings.Contains(string(saved), "fec_memory_path: none") {
		t.Fatalf("expected fec_memory_path: none in saved YAML:\n%s", string(saved))
	}
}

func TestValidateV171Constraints(t *testing.T) {
	cfg := DefaultKCPConfig()
	cfg.PSK = "secret"
	cfg.Endpoints = []Endpoint{
		{
			Name:       "v6-node",
			ServerAddr: "[2001:db8::1]:443",
			HTTP:       &HTTPInbound{Listen: "127.0.0.1:10821"},
		},
	}
	// IPv6 + TLS + FEC max MTU is 1415 - 4 - 8 = 1403
	cfg.KCP.MTU = 1410
	if err := cfg.Validate(true); err == nil {
		t.Fatalf("expected IPv6 MTU 1410 with TLS+FEC to fail validation")
	}
	cfg.KCP.MTU = 1350
	if err := cfg.Validate(true); err != nil {
		t.Fatalf("expected IPv6 MTU 1350 to pass, got %v", err)
	}

	// Bad fingerprint
	cfg.TLS.Fingerprint = "edge"
	if err := cfg.Validate(true); err == nil {
		t.Fatalf("expected unsupported fingerprint to fail validation")
	}
	cfg.TLS.Fingerprint = "firefox"
	if err := cfg.Validate(true); err != nil {
		t.Fatalf("expected firefox fingerprint to pass, got %v", err)
	}

	// Mismatched FEC shards
	cfg.KCP.DataShards = 10
	cfg.KCP.ParityShards = 0
	if err := cfg.Validate(true); err == nil {
		t.Fatalf("expected mismatched data_shards/parity_shards to fail validation")
	}
}

func TestLoadDesktopSettingsStripsUTF8BOM(t *testing.T) {
	dir := t.TempDir()
	bomJSON := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"mixed_port":7899,"mode":"global"}`)...)
	if err := AtomicWriteWithBackup(filepath.Join(dir, "app.json"), bomJSON); err != nil {
		t.Fatal(err)
	}
	ds, err := LoadDesktopSettings(dir)
	if err != nil {
		t.Fatalf("LoadDesktopSettings failed on UTF-8 BOM: %v", err)
	}
	if ds.MixedPort != 7899 || ds.Mode != "global" {
		t.Fatalf("unexpected settings after BOM strip: %+v", ds)
	}
}
