package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"kcp-over-tcp-desktop/internal/config"
	"kcp-over-tcp-desktop/internal/kcp"
	"kcp-over-tcp-desktop/internal/platform"
	"kcp-over-tcp-desktop/internal/router"
	"kcp-over-tcp-desktop/internal/sysproxy"
)

// PingResult stores the latest latency probe result for an endpoint.
type PingResult struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	LatencyMs  int64  `json:"latency_ms"`
	Method     string `json:"method"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

// Controller coordinates kcp-over-tcp.exe, the built-in Clash-style rule router,
// Windows system proxy, configuration files, and telemetry.
type Controller struct {
	DataDir  string
	UIListen string
	Version  string
	Logs     *config.LogBuffer
	KCP      *kcp.Manager
	Router   *router.Server

	mu         sync.RWMutex
	settings   config.DesktopSettings
	kcpCfg     config.KCPConfig
	kcpExists  bool
	latencies  map[string]PingResult
	envCache   platform.EnvInfo
	envCached  time.Time
}

func New(dataDir, uiListen, version string) (*Controller, error) {
	_ = os.MkdirAll(dataDir, 0755)
	logs := config.NewLogBuffer(1500)
	ds, err := config.LoadDesktopSettings(dataDir)
	if err != nil {
		return nil, err
	}
	kc, _, exists, err := config.LoadKCPConfig(ds.KCPConfigPath)
	if err != nil {
		return nil, err
	}
	c := &Controller{
		DataDir:   dataDir,
		UIListen:  uiListen,
		Version:   version,
		Logs:      logs,
		KCP:       kcp.NewManager(dataDir, logs),
		settings:  ds,
		kcpCfg:    kc,
		kcpExists: exists,
		latencies: make(map[string]PingResult),
	}
	c.Router = router.NewServer(dataDir, logs, c.PickBestNode)
	c.Router.UpdateConfig(kc, ds)
	return c, nil
}

func (c *Controller) Settings() config.DesktopSettings {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.settings
	cp.CustomRules = append([]config.RuleItem(nil), c.settings.CustomRules...)
	return cp
}

func (c *Controller) KCPConfig() (config.KCPConfig, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.kcpCfg, c.kcpExists
}

func (c *Controller) ReloadFromDisk() error {
	ds, err := config.LoadDesktopSettings(c.DataDir)
	if err != nil {
		return err
	}
	kc, _, exists, err := config.LoadKCPConfig(ds.KCPConfigPath)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.settings = ds
	c.kcpCfg = kc
	c.kcpExists = exists
	c.mu.Unlock()
	c.Router.UpdateConfig(kc, ds)
	return nil
}

func (c *Controller) SaveSettings(ds config.DesktopSettings) error {
	ds.Normalize(c.DataDir)
	if err := config.SaveDesktopSettings(c.DataDir, ds); err != nil {
		return err
	}
	c.mu.Lock()
	prevPort := c.settings.MixedPort
	prevLAN := c.settings.AllowLAN
	c.settings = ds
	kc := c.kcpCfg
	c.mu.Unlock()

	c.Router.UpdateConfig(kc, ds)
	if c.Router.Status().Running && (prevPort != ds.MixedPort || prevLAN != ds.AllowLAN) {
		c.Router.Stop()
		if err := c.Router.Start(kc, ds); err != nil {
			return err
		}
	}
	if ds.SystemProxy && c.Router.Status().Running {
		if err := c.ApplySystemProxy(true); err != nil {
			return err
		}
	} else if !ds.SystemProxy {
		_ = sysproxy.Disable()
	}
	return nil
}

func (c *Controller) SaveKCPConfig(kc config.KCPConfig) ([]byte, error) {
	ds := c.Settings()
	raw, err := config.SaveKCPConfig(ds.KCPConfigPath, kc)
	if err != nil {
		return nil, err
	}
	kc.Normalize()
	c.mu.Lock()
	c.kcpCfg = kc
	c.kcpExists = true
	c.mu.Unlock()
	c.Router.UpdateConfig(kc, ds)
	if ds.SystemProxy && c.Router.Status().Running {
		_ = c.ApplySystemProxy(true)
	}
	return raw, nil
}

// StartAll starts the built-in rule router, kcp-over-tcp core (when configured), and applies system proxy if enabled.
func (c *Controller) StartAll() error {
	ds := c.Settings()
	kc, exists := c.KCPConfig()
	if err := c.Router.Start(kc, ds); err != nil {
		c.Logs.Add("desktop", "start built-in router failed: "+err.Error())
		return err
	}
	var kcpErr error
	if exists && len(kc.Endpoints) > 0 {
		if err := c.KCP.Start(ds); err != nil {
			kcpErr = err
			c.Logs.Add("desktop", "WARNING: start kcp-over-tcp failed: "+err.Error())
		}
	}
	if ds.SystemProxy {
		if err := c.ApplySystemProxy(true); err != nil {
			c.Logs.Add("desktop", "WARNING: enable system proxy failed: "+err.Error())
		}
	}
	return kcpErr
}

// StopAll disables system proxy (safety!), stops kcp-over-tcp core, and stops built-in router.
func (c *Controller) StopAll() {
	_ = sysproxy.Disable()
	_ = c.KCP.Stop()
	c.Router.Stop()
}

func (c *Controller) RestartKCP() error {
	ds := c.Settings()
	return c.KCP.Restart(ds)
}

func (c *Controller) BuildBypassString(ds config.DesktopSettings, kc config.KCPConfig) string {
	base := strings.TrimSpace(ds.ProxyBypass)
	parts := strings.Split(base, ";")
	seen := make(map[string]bool)
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			return
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	for _, p := range parts {
		add(p)
	}
	for _, ep := range kc.Endpoints {
		h, _, ip, err := config.ParseServerHost(ep.ServerAddr)
		if err == nil {
			if ip.IsValid() {
				add(ip.String())
			} else {
				add(h)
			}
		}
	}
	return strings.Join(out, ";")
}

func (c *Controller) ApplySystemProxy(enable bool) error {
	ds := c.Settings()
	kc, _ := c.KCPConfig()
	if !enable {
		if err := sysproxy.Disable(); err != nil {
			return err
		}
		ds.SystemProxy = false
		_ = config.SaveDesktopSettings(c.DataDir, ds)
		c.mu.Lock()
		c.settings = ds
		c.mu.Unlock()
		c.Logs.Add("desktop", "system proxy disabled")
		return nil
	}
	if !c.Router.Status().Running {
		if err := c.Router.Start(kc, ds); err != nil {
			return err
		}
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(ds.MixedPort))
	bypass := c.BuildBypassString(ds, kc)
	if err := sysproxy.Enable(addr, bypass); err != nil {
		return err
	}
	ds.SystemProxy = true
	_ = config.SaveDesktopSettings(c.DataDir, ds)
	c.mu.Lock()
	c.settings = ds
	c.mu.Unlock()
	c.Logs.Add("desktop", "system proxy enabled -> "+addr)
	return nil
}

func (c *Controller) SetMode(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "rule" && mode != "global" && mode != "direct" {
		return fmt.Errorf("invalid mode %q", mode)
	}
	ds := c.Settings()
	ds.Mode = mode
	c.Logs.Add("desktop", "routing mode switched -> "+mode)
	return c.SaveSettings(ds)
}

func (c *Controller) SetSelectedNode(name string) error {
	ds := c.Settings()
	ds.SelectedNode = strings.TrimSpace(name)
	if ds.SelectedNode == "" {
		ds.SelectedNode = "auto"
	}
	c.Logs.Add("desktop", "active outbound node -> "+ds.SelectedNode)
	return c.SaveSettings(ds)
}

func (c *Controller) PickBestNode() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var bestName string
	var bestMs int64 = 1<<62 - 1
	for _, ep := range c.kcpCfg.Endpoints {
		if p, ok := c.latencies[ep.Name]; ok && p.OK && p.LatencyMs < bestMs {
			bestMs = p.LatencyMs
			bestName = ep.Name
		}
	}
	return bestName
}

func (c *Controller) EnvInfo(force bool) platform.EnvInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	if force || c.envCached.IsZero() || time.Since(c.envCached) >= 5*time.Second {
		c.envCache = platform.DetectEnv()
		c.envCached = time.Now()
	}
	return c.envCache
}

func (c *Controller) InvalidateEnv() {
	c.mu.Lock()
	c.envCached = time.Time{}
	c.mu.Unlock()
}

func (c *Controller) Latencies() map[string]PingResult {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]PingResult, len(c.latencies))
	for k, v := range c.latencies {
		out[k] = v
	}
	return out
}

func (c *Controller) PingEndpoint(ctx context.Context, ep config.Endpoint, mode, testURL string) PingResult {
	res := PingResult{
		Name:      ep.Name,
		CheckedAt: time.Now().Format(time.RFC3339),
	}
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if testURL == "" {
		testURL = c.Settings().DelayTestURL
	}
	kcpRunning := c.KCP.Status(c.Settings().KCPBinaryPath).State == kcp.StateRunning
	tryProxy := (mode == "proxy") || (mode == "auto" && kcpRunning)
	if tryProxy && ((ep.HTTP != nil && ep.HTTP.Listen != "") || (ep.SOCKS5 != nil && ep.SOCKS5.Listen != "")) {
		var tr *http.Transport
		if ep.HTTP != nil && ep.HTTP.Listen != "" {
			res.Method = "http-proxy"
			u := &url.URL{Scheme: "http", Host: ep.HTTP.Listen}
			if ep.HTTP.Username != "" {
				u.User = url.UserPassword(ep.HTTP.Username, ep.HTTP.Password)
			}
			tr = &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}
		} else {
			res.Method = "socks5-proxy"
			s5Addr := ep.SOCKS5.Listen
			s5User, s5Pass := ep.SOCKS5.Username, ep.SOCKS5.Password
			d := &net.Dialer{Timeout: 5 * time.Second}
			tr = &http.Transport{
				DisableKeepAlives: true,
				DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
					return router.DialViaSOCKS5(dctx, d, s5Addr, addr, s5User, s5Pass)
				},
			}
		}
		defer tr.CloseIdleConnections()
		cli := &http.Client{Transport: tr, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, testURL, nil)
		if err != nil {
			res.Error = err.Error()
			c.setLatency(res)
			return res
		}
		start := time.Now()
		resp, err := cli.Do(req)
		res.LatencyMs = time.Since(start).Milliseconds()
		if err != nil {
			res.Error = err.Error()
			c.setLatency(res)
			return res
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
		_ = resp.Body.Close()
		res.StatusCode = resp.StatusCode
		if res.LatencyMs == 0 {
			res.LatencyMs = 1
		}
		if resp.StatusCode >= 500 {
			res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
			c.setLatency(res)
			return res
		}
		res.OK = true
		c.setLatency(res)
		return res
	}

	// Fallback: direct TCP handshake probe
	res.Method = "tcp"
	host, port, ip, err := config.ParseServerHost(ep.ServerAddr)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	tgt := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if ip.IsValid() {
		tgt = net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	}
	var d net.Dialer
	start := time.Now()
	conn, err := d.DialContext(pctx, "tcp", tgt)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		msg := err.Error()
		if kcpRunning && strings.Contains(strings.ToLower(msg), "forbidden by its access permissions") {
			msg = "代理运行中已被防 RST 防火墙拦截 TCP 直连，请使用「自动」或「代理」测速"
		}
		res.Error = msg
		c.setLatency(res)
		return res
	}
	_ = conn.Close()
	if res.LatencyMs == 0 {
		res.LatencyMs = 1
	}
	res.OK = true
	c.setLatency(res)
	return res
}

func (c *Controller) setLatency(r PingResult) {
	c.mu.Lock()
	c.latencies[r.Name] = r
	c.mu.Unlock()
}

func (c *Controller) PingAll(ctx context.Context, mode, testURL string) []PingResult {
	kc, _ := c.KCPConfig()
	if mode == "" {
		mode = "auto"
	}
	results := make([]PingResult, len(kc.Endpoints))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, ep := range kc.Endpoints {
		wg.Add(1)
		go func(idx int, e config.Endpoint) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = c.PingEndpoint(ctx, e, mode, testURL)
		}(i, ep)
	}
	wg.Wait()
	return results
}
