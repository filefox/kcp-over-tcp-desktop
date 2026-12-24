package config

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// KCPConfig represents the kcp-over-tcp client.yaml structure managed by the desktop app.
type KCPConfig struct {
	Mode               string            `yaml:"mode" json:"mode"`
	PSK                string            `yaml:"psk" json:"psk"`
	Cipher             string            `yaml:"cipher" json:"cipher"`
	Interface          string            `yaml:"interface,omitempty" json:"interface,omitempty"`
	LocalIP            string            `yaml:"local_ip,omitempty" json:"local_ip,omitempty"`
	GatewayMAC         string            `yaml:"gateway_mac,omitempty" json:"gateway_mac,omitempty"`
	VerifyChecksum     *bool             `yaml:"verify_checksum,omitempty" json:"verify_checksum"`
	KeepaliveInterval  string            `yaml:"keepalive_interval,omitempty" json:"keepalive_interval"`
	DNSRefreshInterval string            `yaml:"dns_refresh_interval,omitempty" json:"dns_refresh_interval"`
	ConnNum            int               `yaml:"conn_num,omitempty" json:"conn_num"`
	StripeConns        any               `yaml:"stripe_conns,omitempty" json:"stripe_conns"`
	TLS                TLSConfig         `yaml:"tls" json:"tls"`
	KCP                KCPOptions        `yaml:"kcp" json:"kcp"`
	ClashProvider      ClashProviderConf `yaml:"clash_provider,omitempty" json:"clash_provider"`
	Endpoints          []Endpoint        `yaml:"endpoints" json:"endpoints"`
}

type TLSConfig struct {
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	SNI         string   `yaml:"sni,omitempty" json:"sni"`
	ALPN        []string `yaml:"alpn,omitempty" json:"alpn"`
	Fingerprint string   `yaml:"fingerprint,omitempty" json:"fingerprint"`
}

type KCPOptions struct {
	Mode             string  `yaml:"mode,omitempty" json:"mode"`
	MTU              int     `yaml:"mtu,omitempty" json:"mtu"`
	SndWnd           int     `yaml:"sndwnd,omitempty" json:"sndwnd"`
	RcvWnd           int     `yaml:"rcvwnd,omitempty" json:"rcvwnd"`
	DataShards       int     `yaml:"data_shards,omitempty" json:"data_shards"`
	ParityShards     int     `yaml:"parity_shards,omitempty" json:"parity_shards"`
	AutoFEC          *bool   `yaml:"auto_fec,omitempty" json:"auto_fec"`
	AutoTune         *bool   `yaml:"auto_tune,omitempty" json:"auto_tune"`
	BandwidthMbps    int     `yaml:"bandwidth_mbps,omitempty" json:"bandwidth_mbps"`
	MaxBandwidthMbps int     `yaml:"max_bandwidth_mbps,omitempty" json:"max_bandwidth_mbps"`
	BrutalMaxLoss    float64 `yaml:"brutal_max_loss,omitempty" json:"brutal_max_loss"`
	BrutalBurstKB    int     `yaml:"brutal_burst_kb,omitempty" json:"brutal_burst_kb"`
}

type ClashProviderConf struct {
	Listen     string `yaml:"listen,omitempty" json:"listen"`
	PublicHost string `yaml:"public_host,omitempty" json:"public_host"`
}

type Endpoint struct {
	Name        string          `yaml:"name" json:"name"`
	Group       string          `yaml:"group,omitempty" json:"group,omitempty"`
	ServerAddr  string          `yaml:"server_addr" json:"server_addr"`
	PSK         string          `yaml:"psk,omitempty" json:"psk,omitempty"`
	Cipher      string          `yaml:"cipher,omitempty" json:"cipher,omitempty"`
	ConnNum     int             `yaml:"conn_num,omitempty" json:"conn_num,omitempty"`
	StripeConns any             `yaml:"stripe_conns,omitempty" json:"stripe_conns,omitempty"`
	TLS         *TLSConfig      `yaml:"tls,omitempty" json:"tls,omitempty"`
	KCP         *KCPOptions     `yaml:"kcp,omitempty" json:"kcp,omitempty"`
	VLESS       *VLESSInbound   `yaml:"vless,omitempty" json:"vless,omitempty"`
	HTTP        *HTTPInbound    `yaml:"http,omitempty" json:"http,omitempty"`
	SOCKS5      *SOCKS5Inbound  `yaml:"socks5,omitempty" json:"socks5,omitempty"`
	Forward     *ForwardInbound `yaml:"forward,omitempty" json:"forward,omitempty"`
}

type VLESSInbound struct {
	Listen string `yaml:"listen" json:"listen"`
	UUID   string `yaml:"uuid" json:"uuid"`
}

type HTTPInbound struct {
	Listen   string `yaml:"listen" json:"listen"`
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
}

type SOCKS5Inbound struct {
	Listen   string `yaml:"listen" json:"listen"`
	Username string `yaml:"username,omitempty" json:"username,omitempty"`
	Password string `yaml:"password,omitempty" json:"password,omitempty"`
}

type ForwardInbound struct {
	Listen string `yaml:"listen" json:"listen"`
	Target string `yaml:"target" json:"target"`
}

func boolPtr(v bool) *bool { return &v }

// DefaultKCPConfig returns a clean client.yaml starter config.
func DefaultKCPConfig() KCPConfig {
	return KCPConfig{
		Mode:               "client",
		Cipher:             "auto",
		VerifyChecksum:     boolPtr(true),
		KeepaliveInterval:  "20s",
		DNSRefreshInterval: "60s",
		ConnNum:            1,
		StripeConns:        "auto",
		TLS: TLSConfig{
			Enabled:     true,
			SNI:         "www.microsoft.com",
			ALPN:        []string{"h2", "http/1.1"},
			Fingerprint: "chrome",
		},
		KCP: KCPOptions{
			Mode:          "brutal",
			MTU:           1350,
			SndWnd:        4096,
			RcvWnd:        4096,
			DataShards:    10,
			ParityShards:  3,
			AutoFEC:       boolPtr(true),
			AutoTune:      boolPtr(true),
			BandwidthMbps: 250,
			BrutalMaxLoss: 0.50,
			BrutalBurstKB: 48,
		},
		ClashProvider: ClashProviderConf{
			Listen:     "127.0.0.1:18080",
			PublicHost: "127.0.0.1",
		},
		Endpoints: []Endpoint{},
	}
}

func (c *KCPConfig) Normalize() {
	c.Mode = "client"
	if strings.TrimSpace(c.Cipher) == "" {
		c.Cipher = "auto"
	}
	if c.VerifyChecksum == nil {
		c.VerifyChecksum = boolPtr(true)
	}
	if strings.TrimSpace(c.KeepaliveInterval) == "" {
		c.KeepaliveInterval = "20s"
	}
	if strings.TrimSpace(c.DNSRefreshInterval) == "" {
		c.DNSRefreshInterval = "60s"
	}
	if c.ConnNum <= 0 {
		c.ConnNum = 1
	}
	if c.StripeConns == nil || c.StripeConns == "" {
		c.StripeConns = "auto"
	}
	if c.TLS.SNI == "" {
		c.TLS.SNI = "www.microsoft.com"
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{"h2", "http/1.1"}
	}
	if c.TLS.Fingerprint == "" {
		c.TLS.Fingerprint = "chrome"
	}
	if c.KCP.Mode == "" {
		c.KCP.Mode = "brutal"
	}
	if c.KCP.MTU == 0 {
		c.KCP.MTU = 1350
	}
	if c.KCP.SndWnd == 0 {
		c.KCP.SndWnd = 4096
	}
	if c.KCP.RcvWnd == 0 {
		c.KCP.RcvWnd = 4096
	}
	if c.KCP.AutoFEC == nil {
		c.KCP.AutoFEC = boolPtr(true)
	}
	if c.KCP.AutoTune == nil {
		c.KCP.AutoTune = boolPtr(true)
	}
	if c.Endpoints == nil {
		c.Endpoints = []Endpoint{}
	}
}

// Validate checks basic correctness of a client.yaml config before saving or starting.
func (c *KCPConfig) Validate(requireEndpoints bool) error {
	if requireEndpoints && len(c.Endpoints) == 0 {
		return errors.New("请至少添加一个 FakeTCP 节点")
	}
	seenName := make(map[string]bool)
	seenPort := make(map[string]string)
	for i, ep := range c.Endpoints {
		name := strings.TrimSpace(ep.Name)
		if name == "" {
			return fmt.Errorf("第 %d 个节点名称不能为空", i+1)
		}
		if seenName[name] {
			return fmt.Errorf("节点名称 %q 重复", name)
		}
		seenName[name] = true
		if strings.TrimSpace(ep.ServerAddr) == "" {
			return fmt.Errorf("节点 %q 服务器地址不能为空", name)
		}
		if strings.TrimSpace(c.PSK) == "" && strings.TrimSpace(ep.PSK) == "" {
			return fmt.Errorf("节点 %q 缺少 PSK（请填写全局 PSK 或节点独立 PSK）", name)
		}
		hasInbound := false
		checkListen := func(label, addr string) error {
			if strings.TrimSpace(addr) == "" {
				return nil
			}
			if _, _, err := net.SplitHostPort(addr); err != nil {
				return fmt.Errorf("节点 %q %s 监听地址无效: %w", name, label, err)
			}
			if prev, dup := seenPort[addr]; dup {
				return fmt.Errorf("本地监听地址 %q 冲突（%s 与 %s）", addr, prev, name)
			}
			seenPort[addr] = name
			hasInbound = true
			return nil
		}
		if ep.VLESS != nil {
			if err := checkListen("VLESS", ep.VLESS.Listen); err != nil {
				return err
			}
			if ep.VLESS.Listen != "" && len(strings.ReplaceAll(strings.TrimSpace(ep.VLESS.UUID), "-", "")) != 32 {
				return fmt.Errorf("节点 %q VLESS UUID 无效", name)
			}
		}
		if ep.HTTP != nil {
			if err := checkListen("HTTP", ep.HTTP.Listen); err != nil {
				return err
			}
		}
		if ep.SOCKS5 != nil {
			if err := checkListen("SOCKS5", ep.SOCKS5.Listen); err != nil {
				return err
			}
		}
		if ep.Forward != nil {
			if err := checkListen("Forward", ep.Forward.Listen); err != nil {
				return err
			}
		}
		if !hasInbound {
			return fmt.Errorf("节点 %q 至少需要配置一个本地入站（VLESS/HTTP/SOCKS5/Forward）", name)
		}
	}
	return nil
}

// ParseServerHost extracts the bare host/IP and port from server_addr (defaults to 443).
func ParseServerHost(addr string) (host string, port uint16, ip netip.Addr, err error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", 0, netip.Addr{}, errors.New("empty server_addr")
	}
	if parsed, perr := netip.ParseAddr(addr); perr == nil {
		parsed = parsed.Unmap()
		return parsed.String(), 443, parsed, nil
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		parsed, perr := netip.ParseAddr(addr[1 : len(addr)-1])
		if perr != nil {
			return "", 0, netip.Addr{}, perr
		}
		parsed = parsed.Unmap()
		return parsed.String(), 443, parsed, nil
	}
	if h, ps, serr := net.SplitHostPort(addr); serr == nil {
		pn, cerr := strconv.Atoi(ps)
		if cerr != nil || pn <= 0 || pn > 65535 {
			return "", 0, netip.Addr{}, fmt.Errorf("invalid port %q", ps)
		}
		if parsed, perr := netip.ParseAddr(h); perr == nil {
			parsed = parsed.Unmap()
			return parsed.String(), uint16(pn), parsed, nil
		}
		return h, uint16(pn), netip.Addr{}, nil
	}
	return addr, 443, netip.Addr{}, nil
}

// LoadKCPConfig loads client.yaml from path (or returns default if missing).
func LoadKCPConfig(path string) (KCPConfig, string, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			def := DefaultKCPConfig()
			yml, _ := yaml.Marshal(&def)
			return def, string(yml), false, nil
		}
		return KCPConfig{}, "", false, err
	}
	var cfg KCPConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return DefaultKCPConfig(), string(raw), true, nil
	}
	cfg.Normalize()
	return cfg, string(raw), true, nil
}

// SaveKCPConfig validates and atomically writes client.yaml with rolling backups.
func SaveKCPConfig(path string, cfg KCPConfig) ([]byte, error) {
	cfg.Normalize()
	if err := cfg.Validate(false); err != nil {
		return nil, err
	}
	data, err := yaml.Marshal(&cfg)
	if err != nil {
		return nil, err
	}
	if err := AtomicWriteWithBackup(path, data); err != nil {
		return nil, err
	}
	return data, nil
}

// AtomicWriteWithBackup writes data atomically and keeps the latest 5 .bak.* backups.
func AtomicWriteWithBackup(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if existing, err := os.ReadFile(path); err == nil {
		bak := fmt.Sprintf("%s.bak.%s", path, time.Now().Format("20060102150405"))
		_ = os.WriteFile(bak, existing, 0600)
		matches, _ := filepath.Glob(path + ".bak.*")
		sort.Sort(sort.Reverse(sort.StringSlice(matches)))
		if len(matches) > 5 {
			for _, old := range matches[5:] {
				_ = os.Remove(old)
			}
		}
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ListBackups returns backup basenames sorted newest-first.
func ListBackups(path string) []string {
	matches, _ := filepath.Glob(path + ".bak.*")
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, filepath.Base(m))
	}
	return out
}

// UsedPorts returns all local TCP ports referenced by KCPConfig.
func UsedPorts(cfg *KCPConfig) map[int]bool {
	used := make(map[int]bool)
	add := func(addr string) {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			if n, cerr := strconv.Atoi(p); cerr == nil && n > 0 {
				used[n] = true
			}
		}
	}
	add(cfg.ClashProvider.Listen)
	for _, ep := range cfg.Endpoints {
		if ep.VLESS != nil {
			add(ep.VLESS.Listen)
		}
		if ep.HTTP != nil {
			add(ep.HTTP.Listen)
		}
		if ep.SOCKS5 != nil {
			add(ep.SOCKS5.Listen)
		}
		if ep.Forward != nil {
			add(ep.Forward.Listen)
		}
	}
	return used
}

// NextFreePort returns the first unused TCP port >= start.
func NextFreePort(used map[int]bool, start int) int {
	for p := start; p <= 65535; p++ {
		if !used[p] {
			used[p] = true
			return p
		}
	}
	return start
}

// GenerateUUID returns a random RFC 4122 v4 UUID.
func GenerateUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// GenerateHex returns n random bytes hex-encoded.
func GenerateHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
