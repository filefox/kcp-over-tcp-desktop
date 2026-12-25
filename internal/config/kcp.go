package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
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

const (
	RecommendedCoreVersion = "v1.7.1"
	MinKCPMTU              = 256
	MaxPlaintextMTU        = 1435
	MaxPlaintextMTUV6      = 1415
	TLSExtraOverhead       = 4
	FECHeaderOverhead      = 8
)

// StripeConns accepts "auto"/""/0 (automatic 1..8 parallel pipes by bandwidth/loss/RTT) or an explicit integer in [1, 8].
type StripeConns int

func (s *StripeConns) UnmarshalYAML(value *yaml.Node) error {
	if value == nil || (value.Kind == yaml.ScalarNode && value.Tag == "!!null") {
		*s = 0
		return nil
	}
	if value.Kind == yaml.ScalarNode && value.Tag == "!!str" {
		txt := strings.TrimSpace(strings.ToLower(value.Value))
		if txt == "" || txt == "auto" {
			*s = 0
			return nil
		}
		n, err := strconv.Atoi(txt)
		if err != nil {
			return fmt.Errorf("invalid stripe_conns %q: must be \"auto\" or an integer in [0, 8]", value.Value)
		}
		*s = StripeConns(n)
		return nil
	}
	var n int
	if err := value.Decode(&n); err != nil {
		return fmt.Errorf("invalid stripe_conns %q: must be \"auto\" or an integer in [0, 8]", value.Value)
	}
	*s = StripeConns(n)
	return nil
}

func (s StripeConns) MarshalYAML() (any, error) {
	if s == 0 {
		return "auto", nil
	}
	return int(s), nil
}

func (s *StripeConns) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*s = 0
		return nil
	}
	var str string
	if err := json.Unmarshal(data, &str); err == nil {
		txt := strings.TrimSpace(strings.ToLower(str))
		if txt == "" || txt == "auto" {
			*s = 0
			return nil
		}
		n, err := strconv.Atoi(txt)
		if err != nil {
			return fmt.Errorf("invalid stripe_conns %q: must be \"auto\" or an integer in [0, 8]", str)
		}
		*s = StripeConns(n)
		return nil
	}
	var num float64
	if err := json.Unmarshal(data, &num); err == nil {
		n := int(num)
		if float64(n) != num {
			return fmt.Errorf("invalid stripe_conns %v: must be an integer in [0, 8]", num)
		}
		*s = StripeConns(n)
		return nil
	}
	return fmt.Errorf("invalid stripe_conns %s", trimmed)
}

func (s StripeConns) MarshalJSON() ([]byte, error) {
	if s == 0 {
		return json.Marshal("auto")
	}
	return json.Marshal(int(s))
}

// KCPConfig represents the kcp-over-tcp v1.7.1 client.yaml structure managed by the desktop app.
type KCPConfig struct {
	Mode               string            `yaml:"mode" json:"mode"`
	PSK                string            `yaml:"psk" json:"psk"`
	Cipher             string            `yaml:"cipher" json:"cipher"`
	Interface          string            `yaml:"interface,omitempty" json:"interface,omitempty"`
	LocalIP            string            `yaml:"local_ip,omitempty" json:"local_ip,omitempty"`
	GatewayMAC         string            `yaml:"gateway_mac,omitempty" json:"gateway_mac,omitempty"`
	VerifyChecksum     *bool             `yaml:"verify_checksum,omitempty" json:"verify_checksum"`
	KeepaliveInterval  string            `yaml:"keepalive_interval,omitempty" json:"keepalive_interval"`
	SessionTimeout     string            `yaml:"session_timeout,omitempty" json:"session_timeout,omitempty"`
	PendingLimit       int               `yaml:"pending_limit,omitempty" json:"pending_limit,omitempty"`
	PendingTimeout     string            `yaml:"pending_timeout,omitempty" json:"pending_timeout,omitempty"`
	DNSRefreshInterval string            `yaml:"dns_refresh_interval,omitempty" json:"dns_refresh_interval"`
	ConnNum            int               `yaml:"conn_num,omitempty" json:"conn_num"`
	StripeConns        StripeConns       `yaml:"stripe_conns" json:"stripe_conns"`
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
	FECMemoryPath    string  `yaml:"fec_memory_path,omitempty" json:"fec_memory_path,omitempty"`
	AutoTune         *bool   `yaml:"auto_tune,omitempty" json:"auto_tune"`
	Interval         int     `yaml:"interval,omitempty" json:"interval,omitempty"`
	Resend           *int    `yaml:"resend,omitempty" json:"resend,omitempty"`
	NoDelay          *int    `yaml:"nodelay,omitempty" json:"nodelay,omitempty"`
	NC               *int    `yaml:"nc,omitempty" json:"nc,omitempty"`
	ACKNoDelay       *bool   `yaml:"ack_nodelay,omitempty" json:"ack_nodelay,omitempty"`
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
	StripeConns *StripeConns    `yaml:"stripe_conns,omitempty" json:"stripe_conns,omitempty"`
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

func defaultBrutalWnd(k KCPOptions) int {
	autoTune := k.AutoTune == nil || *k.AutoTune
	if k.BandwidthMbps >= 600 || (k.BandwidthMbps == 0 && autoTune) {
		return 8192
	}
	return 4096
}

// DefaultKCPConfig returns a clean kcp-over-tcp v1.7.1 client.yaml starter config.
func DefaultKCPConfig() KCPConfig {
	return KCPConfig{
		Mode:               "client",
		Cipher:             "auto",
		VerifyChecksum:     boolPtr(true),
		KeepaliveInterval:  "20s",
		DNSRefreshInterval: "60s",
		ConnNum:            1,
		StripeConns:        0, // "auto"
		TLS: TLSConfig{
			Enabled:     true,
			SNI:         "www.microsoft.com",
			ALPN:        []string{"h2", "http/1.1"},
			Fingerprint: "chrome",
		},
		KCP: KCPOptions{
			Mode:             "brutal",
			MTU:              1350,
			SndWnd:           4096,
			RcvWnd:           4096,
			DataShards:       10,
			ParityShards:     3,
			AutoFEC:          boolPtr(true),
			AutoTune:         boolPtr(true),
			BandwidthMbps:    250,
			MaxBandwidthMbps: 1000,
			BrutalMaxLoss:    0.50,
			BrutalBurstKB:    48,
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
	c.Cipher = strings.ToLower(strings.TrimSpace(c.Cipher))
	if c.Cipher == "" {
		c.Cipher = "auto"
	}
	c.Interface = strings.TrimSpace(c.Interface)
	c.LocalIP = strings.TrimSpace(c.LocalIP)
	c.GatewayMAC = strings.TrimSpace(c.GatewayMAC)
	if c.VerifyChecksum == nil {
		c.VerifyChecksum = boolPtr(true)
	}
	if strings.TrimSpace(c.KeepaliveInterval) == "" {
		c.KeepaliveInterval = "20s"
	}
	if strings.TrimSpace(c.DNSRefreshInterval) == "" {
		c.DNSRefreshInterval = "60s"
	}
	if c.StripeConns > 1 && c.ConnNum < int(c.StripeConns) {
		c.ConnNum = int(c.StripeConns)
	}
	if c.ConnNum <= 0 {
		c.ConnNum = 1
	}
	c.TLS.SNI = strings.TrimSpace(c.TLS.SNI)
	if c.TLS.SNI == "" {
		c.TLS.SNI = "www.microsoft.com"
	}
	if len(c.TLS.ALPN) == 0 {
		c.TLS.ALPN = []string{"h2", "http/1.1"}
	}
	c.TLS.Fingerprint = strings.ToLower(strings.TrimSpace(c.TLS.Fingerprint))
	if c.TLS.Fingerprint == "" {
		c.TLS.Fingerprint = "chrome"
	}
	c.KCP.Mode = strings.ToLower(strings.TrimSpace(c.KCP.Mode))
	if c.KCP.Mode == "" {
		c.KCP.Mode = "brutal"
	}
	c.KCP.FECMemoryPath = strings.TrimSpace(c.KCP.FECMemoryPath)
	if c.KCP.DataShards == 0 && c.KCP.ParityShards == 0 && c.KCP.AutoFEC != nil && *c.KCP.AutoFEC {
		c.KCP.DataShards = 10
		c.KCP.ParityShards = 3
	}
	if c.KCP.MTU == 0 {
		c.KCP.MTU = 1350
	}
	if c.KCP.AutoTune == nil {
		c.KCP.AutoTune = boolPtr(true)
	}
	if c.KCP.AutoFEC == nil {
		c.KCP.AutoFEC = boolPtr(c.KCP.DataShards > 0 && c.KCP.ParityShards > 0)
	}
	if c.KCP.SndWnd == 0 {
		if c.KCP.Mode == "brutal" {
			c.KCP.SndWnd = defaultBrutalWnd(c.KCP)
		} else {
			c.KCP.SndWnd = 2048
		}
	}
	if c.KCP.RcvWnd == 0 {
		if c.KCP.Mode == "brutal" {
			c.KCP.RcvWnd = defaultBrutalWnd(c.KCP)
		} else {
			c.KCP.RcvWnd = 2048
		}
	}
	if c.KCP.BrutalMaxLoss == 0 {
		c.KCP.BrutalMaxLoss = 0.50
	}
	if c.KCP.BrutalBurstKB == 0 {
		c.KCP.BrutalBurstKB = 48
	}
	if c.Endpoints == nil {
		c.Endpoints = []Endpoint{}
	}
	for i := range c.Endpoints {
		ep := &c.Endpoints[i]
		ep.Name = strings.TrimSpace(ep.Name)
		ep.Group = strings.TrimSpace(ep.Group)
		ep.ServerAddr = strings.TrimSpace(ep.ServerAddr)
		ep.PSK = strings.TrimSpace(ep.PSK)
		ep.Cipher = strings.ToLower(strings.TrimSpace(ep.Cipher))
		if ep.TLS != nil {
			ep.TLS.SNI = strings.TrimSpace(ep.TLS.SNI)
			ep.TLS.Fingerprint = strings.ToLower(strings.TrimSpace(ep.TLS.Fingerprint))
		}
		if ep.KCP != nil {
			ep.KCP.Mode = strings.ToLower(strings.TrimSpace(ep.KCP.Mode))
			ep.KCP.FECMemoryPath = strings.TrimSpace(ep.KCP.FECMemoryPath)
		}
	}
}

func validateCipher(cipher string) error {
	switch cipher {
	case "auto", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305":
		return nil
	default:
		return fmt.Errorf("不支持的加密算法 %q（可选 auto / aes-128-gcm / aes-256-gcm / chacha20-poly1305）", cipher)
	}
}

func validateFingerprint(fp string) error {
	switch fp {
	case "chrome", "firefox", "safari":
		return nil
	default:
		return fmt.Errorf("不支持的 TLS 指纹 %q（可选 chrome / firefox / safari）", fp)
	}
}

func validateKCPMode(mode string) error {
	switch mode {
	case "brutal", "fast3", "fast2", "fast", "normal":
		return nil
	default:
		return fmt.Errorf("不支持的 KCP 模式 %q（可选 brutal / fast3 / fast2 / fast / normal）", mode)
	}
}

func validateKCPOptions(k KCPOptions, tlsEnabled bool, tunnelIP netip.Addr, allowZeroCore bool) error {
	if k.Mode != "" || !allowZeroCore {
		if err := validateKCPMode(k.Mode); err != nil {
			return err
		}
	}
	if k.Interval < 0 || k.Interval > 1000 {
		return fmt.Errorf("kcp.interval %d 超出范围 [0, 1000]", k.Interval)
	}
	if k.BandwidthMbps < 0 || k.BandwidthMbps > 10000 {
		return fmt.Errorf("kcp.bandwidth_mbps %d 超出范围 [0, 10000]", k.BandwidthMbps)
	}
	if k.MaxBandwidthMbps < 0 || k.MaxBandwidthMbps > 10000 {
		return fmt.Errorf("kcp.max_bandwidth_mbps %d 超出范围 [0, 10000]", k.MaxBandwidthMbps)
	}
	if k.BrutalMaxLoss < 0 || k.BrutalMaxLoss > 0.80 {
		return fmt.Errorf("kcp.brutal_max_loss %.2f 超出范围 [0, 0.80]", k.BrutalMaxLoss)
	}
	if k.BrutalBurstKB < 0 || k.BrutalBurstKB > 4096 {
		return fmt.Errorf("kcp.brutal_burst_kb %d 超出范围 [0, 4096]", k.BrutalBurstKB)
	}
	if k.DataShards < 0 || k.ParityShards < 0 {
		return errors.New("kcp.data_shards 与 kcp.parity_shards 不能为负数")
	}
	if (k.DataShards == 0) != (k.ParityShards == 0) {
		return errors.New("kcp.data_shards 与 kcp.parity_shards 必须同时为 0 或同时大于 0")
	}
	if k.MTU != 0 || !allowZeroCore {
		maxMTU := MaxPlaintextMTU
		if tunnelIP.IsValid() && tunnelIP.Is6() {
			maxMTU = MaxPlaintextMTUV6
		}
		if tlsEnabled {
			maxMTU -= TLSExtraOverhead
		}
		if k.DataShards > 0 {
			maxMTU -= FECHeaderOverhead
		}
		if k.MTU < MinKCPMTU || k.MTU > maxMTU {
			return fmt.Errorf("kcp.mtu %d 超出范围 [%d, %d]", k.MTU, MinKCPMTU, maxMTU)
		}
	}
	if !allowZeroCore && (k.SndWnd <= 0 || k.RcvWnd <= 0) {
		return errors.New("kcp.sndwnd 与 kcp.rcvwnd 必须大于 0")
	}
	if allowZeroCore && (k.SndWnd < 0 || k.RcvWnd < 0) {
		return errors.New("kcp.sndwnd 与 kcp.rcvwnd 不能为负数")
	}
	return nil
}

// Validate checks correctness of a client.yaml config before saving or starting,
// aligned with kcp-over-tcp v1.7.1 validation rules.
func (c *KCPConfig) Validate(requireEndpoints bool) error {
	if err := validateCipher(c.Cipher); err != nil {
		return err
	}
	if c.StripeConns < 0 || c.StripeConns > 8 {
		return fmt.Errorf("stripe_conns %d 超出范围 [0, 8]", c.StripeConns)
	}
	if c.ConnNum <= 0 {
		return errors.New("conn_num 必须大于 0")
	}
	if err := validateFingerprint(c.TLS.Fingerprint); err != nil {
		return err
	}
	if c.TLS.Enabled && (len(c.TLS.SNI) == 0 || len(c.TLS.SNI) > 253) {
		return fmt.Errorf("无效的 tls.sni %q", c.TLS.SNI)
	}
	if err := validateKCPOptions(c.KCP, c.TLS.Enabled, netip.Addr{}, false); err != nil {
		return err
	}
	if c.LocalIP != "" {
		ip, err := netip.ParseAddr(c.LocalIP)
		if err != nil || ip.Zone() != "" {
			return fmt.Errorf("local_ip %q 不是合法的 IPv4/IPv6 地址", c.LocalIP)
		}
	}
	if c.GatewayMAC != "" {
		mac, err := net.ParseMAC(c.GatewayMAC)
		if err != nil || len(mac) != 6 {
			return fmt.Errorf("gateway_mac %q 不是合法的 6 字节 MAC 地址", c.GatewayMAC)
		}
	}
	if c.KeepaliveInterval != "" {
		if d, err := time.ParseDuration(c.KeepaliveInterval); err != nil || d <= 0 {
			return fmt.Errorf("keepalive_interval %q 无效（示例：20s）", c.KeepaliveInterval)
		}
	}
	if c.DNSRefreshInterval != "" {
		if d, err := time.ParseDuration(c.DNSRefreshInterval); err != nil || d <= 0 {
			return fmt.Errorf("dns_refresh_interval %q 无效（示例：60s）", c.DNSRefreshInterval)
		}
	}
	if c.SessionTimeout != "" {
		if d, err := time.ParseDuration(c.SessionTimeout); err != nil || d <= 0 {
			return fmt.Errorf("session_timeout %q 无效（示例：90s）", c.SessionTimeout)
		}
	}
	if c.PendingTimeout != "" {
		if d, err := time.ParseDuration(c.PendingTimeout); err != nil || d <= 0 {
			return fmt.Errorf("pending_timeout %q 无效（示例：5s）", c.PendingTimeout)
		}
	}
	if c.ClashProvider.Listen != "" {
		if _, _, err := net.SplitHostPort(c.ClashProvider.Listen); err != nil {
			return fmt.Errorf("clash_provider.listen %q 无效: %w", c.ClashProvider.Listen, err)
		}
	}
	if requireEndpoints && len(c.Endpoints) == 0 {
		return errors.New("请至少添加一个 FakeTCP 节点")
	}
	seenName := make(map[string]bool)
	seenPort := make(map[string]string)
	if c.ClashProvider.Listen != "" {
		seenPort[c.ClashProvider.Listen] = "clash_provider"
	}
	for i, ep := range c.Endpoints {
		name := strings.TrimSpace(ep.Name)
		if name == "" {
			return fmt.Errorf("第 %d 个节点名称不能为空", i+1)
		}
		if seenName[name] {
			return fmt.Errorf("节点名称 %q 重复", name)
		}
		seenName[name] = true
		_, _, tunnelIP, err := ParseServerHost(ep.ServerAddr)
		if err != nil {
			return fmt.Errorf("节点 %q 服务器地址无效: %w", name, err)
		}
		if strings.TrimSpace(c.PSK) == "" && strings.TrimSpace(ep.PSK) == "" {
			return fmt.Errorf("节点 %q 缺少 PSK（请填写全局 PSK 或节点独立 PSK）", name)
		}
		if ep.Cipher != "" {
			if err := validateCipher(ep.Cipher); err != nil {
				return fmt.Errorf("节点 %q: %w", name, err)
			}
		}
		if ep.StripeConns != nil && (*ep.StripeConns < 0 || *ep.StripeConns > 8) {
			return fmt.Errorf("节点 %q stripe_conns %d 超出范围 [0, 8]", name, *ep.StripeConns)
		}
		effTLS := c.TLS.Enabled
		if ep.TLS != nil {
			effTLS = ep.TLS.Enabled
			if ep.TLS.Fingerprint != "" {
				if err := validateFingerprint(ep.TLS.Fingerprint); err != nil {
					return fmt.Errorf("节点 %q: %w", name, err)
				}
			}
			effSNI := ep.TLS.SNI
			if effSNI == "" {
				effSNI = c.TLS.SNI
			}
			if effTLS && (len(effSNI) == 0 || len(effSNI) > 253) {
				return fmt.Errorf("节点 %q 无效的 tls.sni %q", name, effSNI)
			}
		}
		effKCP := c.KCP
		if ep.KCP != nil {
			if err := validateKCPOptions(*ep.KCP, effTLS, tunnelIP, true); err != nil {
				return fmt.Errorf("节点 %q: %w", name, err)
			}
			if ep.KCP.MTU > 0 {
				effKCP.MTU = ep.KCP.MTU
			}
			if ep.KCP.DataShards > 0 || ep.KCP.ParityShards > 0 {
				effKCP.DataShards = ep.KCP.DataShards
				effKCP.ParityShards = ep.KCP.ParityShards
			}
		}
		if tunnelIP.IsValid() && tunnelIP.Is6() {
			if err := validateKCPOptions(effKCP, effTLS, tunnelIP, false); err != nil {
				return fmt.Errorf("节点 %q (IPv6): %w", name, err)
			}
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
			if (ep.HTTP.Username == "") != (ep.HTTP.Password == "") {
				return fmt.Errorf("节点 %q HTTP 用户名和密码必须同时填写或同时留空", name)
			}
		}
		if ep.SOCKS5 != nil {
			if err := checkListen("SOCKS5", ep.SOCKS5.Listen); err != nil {
				return err
			}
			if (ep.SOCKS5.Username == "") != (ep.SOCKS5.Password == "") {
				return fmt.Errorf("节点 %q SOCKS5 用户名和密码必须同时填写或同时留空", name)
			}
		}
		if ep.Forward != nil {
			if err := checkListen("Forward", ep.Forward.Listen); err != nil {
				return err
			}
			if ep.Forward.Listen != "" {
				if _, _, err := net.SplitHostPort(ep.Forward.Target); err != nil {
					return fmt.Errorf("节点 %q Forward 目标地址无效: %w", name, err)
				}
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
		if parsed.Zone() != "" {
			return "", 0, netip.Addr{}, fmt.Errorf("address %q must not contain an IPv6 zone", addr)
		}
		parsed = parsed.Unmap()
		return parsed.String(), 443, parsed, nil
	}
	if strings.HasPrefix(addr, "[") && strings.HasSuffix(addr, "]") {
		parsed, perr := netip.ParseAddr(addr[1 : len(addr)-1])
		if perr != nil || !parsed.Is6() || parsed.Zone() != "" {
			return "", 0, netip.Addr{}, fmt.Errorf("invalid bracketed IPv6 %q", addr)
		}
		parsed = parsed.Unmap()
		return parsed.String(), 443, parsed, nil
	}
	if h, ps, serr := net.SplitHostPort(addr); serr == nil {
		if h == "" {
			return "", 0, netip.Addr{}, fmt.Errorf("host is required in %q", addr)
		}
		pn, cerr := strconv.Atoi(ps)
		if cerr != nil || pn <= 0 || pn > 65535 {
			return "", 0, netip.Addr{}, fmt.Errorf("invalid port %q", ps)
		}
		if parsed, perr := netip.ParseAddr(h); perr == nil {
			if parsed.Zone() != "" {
				return "", 0, netip.Addr{}, fmt.Errorf("host %q must not contain an IPv6 zone", h)
			}
			parsed = parsed.Unmap()
			return parsed.String(), uint16(pn), parsed, nil
		}
		return h, uint16(pn), netip.Addr{}, nil
	} else if strings.Contains(addr, ":") {
		return "", 0, netip.Addr{}, fmt.Errorf("invalid host:port %q: %w", addr, serr)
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
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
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
