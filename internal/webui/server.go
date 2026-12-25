package webui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"kcp-over-tcp-desktop/internal/app"
	"kcp-over-tcp-desktop/internal/config"
	"kcp-over-tcp-desktop/internal/platform"
	"kcp-over-tcp-desktop/internal/router"
	"kcp-over-tcp-desktop/internal/sysproxy"
)

//go:embed static/*
var staticFS embed.FS

type Server struct {
	ctrl      *app.Controller
	listen    string
	csrfToken string
	srv       *http.Server
	addr      net.Addr
}

func NewServer(ctrl *app.Controller, listenAddr string) (*Server, error) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:18082"
	}
	tok, err := config.GenerateHex(16)
	if err != nil {
		return nil, err
	}
	return &Server{
		ctrl:      ctrl,
		listen:    listenAddr,
		csrfToken: tok,
	}, nil
}

func (s *Server) Start(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listen)
	if err != nil {
		return err
	}
	s.addr = ln.Addr()
	s.srv = &http.Server{Handler: s.handler()}
	go func() {
		<-ctx.Done()
		_ = s.srv.Close()
	}()
	go func() { _ = s.srv.Serve(ln) }()
	return nil
}

func (s *Server) URL() string {
	if s.addr == nil {
		return "http://" + s.listen + "/"
	}
	h, p, err := net.SplitHostPort(s.addr.String())
	if err != nil {
		return "http://" + s.addr.String() + "/"
	}
	if h == "" || h == "0.0.0.0" || h == "::" {
		h = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(h, p) + "/"
}

func (s *Server) Close() error {
	if s.srv == nil {
		return nil
	}
	return s.srv.Close()
}

func (s *Server) handler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	idxBytes, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		panic(err)
	}
	fileSrv := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			rendered := bytes.ReplaceAll(idxBytes, []byte("__KCP_CSRF_TOKEN__"), []byte(s.csrfToken))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(rendered)
			return
		}
		fileSrv.ServeHTTP(w, r)
	})

	// Status & logs
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/conns", s.handleConns)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/logs/stream", s.handleLogsStream)
	mux.HandleFunc("/api/logs/clear", s.mutate(s.handleLogsClear))

	// Core / System Proxy / Routing Controls
	mux.HandleFunc("/api/control/start", s.mutate(s.handleStart))
	mux.HandleFunc("/api/control/stop", s.mutate(s.handleStop))
	mux.HandleFunc("/api/control/restart", s.mutate(s.handleRestart))
	mux.HandleFunc("/api/control/sysproxy", s.mutate(s.handleSysProxy))
	mux.HandleFunc("/api/control/mode", s.mutate(s.handleMode))
	mux.HandleFunc("/api/control/select", s.mutate(s.handleSelect))
	mux.HandleFunc("/api/control/autostart", s.mutate(s.handleAutoStart))
	mux.HandleFunc("/api/control/elevate", s.mutate(s.handleElevate))
	mux.HandleFunc("/api/control/open-dir", s.mutate(s.handleOpenDir))
	mux.HandleFunc("/api/control/open-url", s.mutate(s.handleOpenURL))

	// Settings & Rules
	mux.HandleFunc("/api/settings", s.handleSettings)
	mux.HandleFunc("/api/rules/parse-batch", s.mutate(s.handleParseRulesBatch))
	mux.HandleFunc("/api/rules/update-cn", s.mutate(s.handleUpdateCNCIDR))

	// KCP Config & Endpoints CRUD
	mux.HandleFunc("/api/kcp/config", s.handleKCPConfig)
	mux.HandleFunc("/api/kcp/endpoints", s.mutate(s.handleEndpointCreate))
	mux.HandleFunc("/api/kcp/endpoints/", s.mutate(s.handleEndpointItem))
	mux.HandleFunc("/api/kcp/batch-import", s.mutate(s.handleBatchImport))

	// Tools
	mux.HandleFunc("/api/tools/generate", s.handleGenerate)
	mux.HandleFunc("/api/tools/interfaces", s.handleInterfaces)
	mux.HandleFunc("/api/tools/ping", s.mutate(s.handlePing))
	mux.HandleFunc("/api/tools/ping-all", s.mutate(s.handlePingAll))

	return s.hostGuard(mux)
}

func (s *Server) hostGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if lh, _, err := net.SplitHostPort(s.listen); err == nil && (lh == "127.0.0.1" || lh == "localhost" || lh == "::1") {
			if host != "127.0.0.1" && host != "localhost" && host != "::1" && host != "" {
				http.Error(w, "forbidden host header", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) mutate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost && r.Method != http.MethodPut && r.Method != http.MethodDelete {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if r.Header.Get("X-KCP-Token") != s.csrfToken {
			writeErr(w, http.StatusForbidden, "invalid CSRF token")
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func decodeJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(v)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	ds := s.ctrl.Settings()
	kc, exists := s.ctrl.KCPConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"version":    s.ctrl.Version,
		"data_dir":   s.ctrl.DataDir,
		"env":        s.ctrl.EnvInfo(false),
		"kcp":        s.ctrl.KCP.Status(ds.KCPBinaryPath),
		"router":     s.ctrl.Router.Status(),
		"sysproxy":   sysproxy.Get(),
		"settings":   ds,
		"kcp_exists": exists,
		"endpoints":  kc.Endpoints,
		"latencies":  s.ctrl.Latencies(),
	})
}

func (s *Server) handleConns(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"connections": s.ctrl.Router.RecentConns(80)})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1500 {
		limit = 300
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": s.ctrl.Logs.Recent(limit)})
}

func (s *Server) handleLogsStream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	ch, cancel := s.ctrl.Logs.Subscribe()
	defer cancel()
	_, _ = io.WriteString(w, ": ok\n\n")
	fl.Flush()
	hb := time.NewTicker(15 * time.Second)
	defer hb.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(e)
			_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-hb.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

func (s *Server) handleLogsClear(w http.ResponseWriter, r *http.Request) {
	s.ctrl.Logs.Clear()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStart(w http.ResponseWriter, r *http.Request) {
	if err := s.ctrl.StartAll(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	s.ctrl.StopAll()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.ctrl.RestartKCP(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSysProxy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.ctrl.ApplySystemProxy(body.Enabled); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": body.Enabled})
}

func (s *Server) handleMode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.ctrl.SetMode(body.Mode); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mode": body.Mode})
}

func (s *Server) handleSelect(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Node string `json:"node"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.ctrl.SetSelectedNode(body.Node); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "selected_node": body.Node})
}

func (s *Server) handleAutoStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := platform.SetAutoStart(body.Enabled, s.ctrl.DataDir, s.listen); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.ctrl.InvalidateEnv()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": body.Enabled})
}

func (s *Server) handleElevate(w http.ResponseWriter, r *http.Request) {
	if platform.IsAdmin() {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "already_admin": true})
		return
	}
	if err := platform.RelaunchAsAdmin([]string{"-data-dir", s.ctrl.DataDir, "-listen", s.listen}); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	go func() {
		time.Sleep(400 * time.Millisecond)
		s.ctrl.StopAll()
		os.Exit(0)
	}()
}

func (s *Server) handleOpenDir(w http.ResponseWriter, r *http.Request) {
	if err := platform.OpenFolder(s.ctrl.DataDir); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOpenURL(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL string `json:"url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	allowed := map[string]bool{
		"https://npcap.com/#download":                              true,
		"https://github.com/filefox/kcp-over-tcp/releases":         true,
		"https://github.com/filefox/kcp-over-tcp/releases/latest":  true,
		"https://github.com/filefox/kcp-over-tcp-desktop/releases": true,
	}
	if !allowed[body.URL] {
		writeErr(w, http.StatusForbidden, "URL not allowed")
		return
	}
	_ = platform.OpenURL(body.URL)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"settings": s.ctrl.Settings()})
	case http.MethodPut:
		if r.Header.Get("X-KCP-Token") != s.csrfToken {
			writeErr(w, http.StatusForbidden, "invalid CSRF token")
			return
		}
		var body config.DesktopSettings
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.ctrl.SaveSettings(body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": s.ctrl.Settings()})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleParseRulesBatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text    string `json:"text"`
		Replace bool   `json:"replace"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var parsed []config.RuleItem
	for _, line := range strings.Split(body.Text, "\n") {
		if item, ok := router.ParseRuleLine(line); ok {
			parsed = append(parsed, item)
		}
	}
	ds := s.ctrl.Settings()
	if body.Replace {
		ds.CustomRules = parsed
	} else {
		ds.CustomRules = append(parsed, ds.CustomRules...)
	}
	if err := s.ctrl.SaveSettings(ds); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "added": len(parsed), "rules": ds.CustomRules})
}

func (s *Server) handleUpdateCNCIDR(w http.ResponseWriter, r *http.Request) {
	n, err := router.DownloadCNCIDRs(r.Context(), s.ctrl.DataDir)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	loaded := s.ctrl.Router.ReloadCNPrefixes()
	s.ctrl.Logs.Add("desktop", fmt.Sprintf("updated CN IP list: %d prefixes", loaded))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": n})
}

func (s *Server) handleKCPConfig(w http.ResponseWriter, r *http.Request) {
	ds := s.ctrl.Settings()
	switch r.Method {
	case http.MethodGet:
		cfg, raw, exists, err := config.LoadKCPConfig(ds.KCPConfigPath)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"config":  cfg,
			"raw":     raw,
			"path":    ds.KCPConfigPath,
			"exists":  exists,
			"backups": config.ListBackups(ds.KCPConfigPath),
		})
	case http.MethodPut:
		if r.Header.Get("X-KCP-Token") != s.csrfToken {
			writeErr(w, http.StatusForbidden, "invalid CSRF token")
			return
		}
		var req struct {
			Config  *config.KCPConfig `json:"config"`
			Raw     string            `json:"raw"`
			Restart bool              `json:"restart"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var outRaw []byte
		var err error
		if req.Raw != "" {
			cleanRaw := strings.TrimPrefix(req.Raw, "\uFEFF")
			var parsed config.KCPConfig
			if uerr := yaml.Unmarshal([]byte(cleanRaw), &parsed); uerr != nil {
				writeErr(w, http.StatusBadRequest, uerr.Error())
				return
			}
			parsed.Normalize()
			if verr := parsed.Validate(false); verr != nil {
				writeErr(w, http.StatusBadRequest, verr.Error())
				return
			}
			if werr := config.AtomicWriteWithBackup(ds.KCPConfigPath, []byte(cleanRaw)); werr != nil {
				writeErr(w, http.StatusInternalServerError, werr.Error())
				return
			}
			_ = s.ctrl.ReloadFromDisk()
			outRaw = []byte(cleanRaw)
		} else if req.Config != nil {
			outRaw, err = s.ctrl.SaveKCPConfig(*req.Config)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		} else {
			writeErr(w, http.StatusBadRequest, "missing config or raw YAML")
			return
		}
		var restartErr string
		if req.Restart {
			if rerr := s.ctrl.RestartKCP(); rerr != nil {
				restartErr = rerr.Error()
			}
		}
		latestCfg, _ := s.ctrl.KCPConfig()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"config":        latestCfg,
			"raw":           string(outRaw),
			"backups":       config.ListBackups(ds.KCPConfigPath),
			"restart_error": restartErr,
		})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleEndpointCreate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint config.Endpoint `json:"endpoint"`
		Restart  bool            `json:"restart"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, _ := s.ctrl.KCPConfig()
	ep := req.Endpoint
	if strings.TrimSpace(ep.Name) == "" {
		ep.Name = fmt.Sprintf("node-%d", len(cfg.Endpoints)+1)
	}
	used := config.UsedPorts(&cfg)
	if ep.VLESS == nil && ep.HTTP == nil && ep.SOCKS5 == nil && ep.Forward == nil {
		vp := config.NextFreePort(used, 10811)
		hp := config.NextFreePort(used, 10821)
		uid, _ := config.GenerateUUID()
		ep.VLESS = &config.VLESSInbound{Listen: fmt.Sprintf("127.0.0.1:%d", vp), UUID: uid}
		ep.HTTP = &config.HTTPInbound{Listen: fmt.Sprintf("127.0.0.1:%d", hp)}
	}
	if ep.VLESS != nil && ep.VLESS.Listen != "" && ep.VLESS.UUID == "" {
		uid, _ := config.GenerateUUID()
		ep.VLESS.UUID = uid
	}
	cfg.Endpoints = append(cfg.Endpoints, ep)
	raw, err := s.ctrl.SaveKCPConfig(cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var restartErr string
	if req.Restart {
		if rerr := s.ctrl.RestartKCP(); rerr != nil {
			restartErr = rerr.Error()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": cfg, "raw": string(raw), "restart_error": restartErr})
}

func (s *Server) handleEndpointItem(w http.ResponseWriter, r *http.Request) {
	idx, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/kcp/endpoints/"))
	if err != nil || idx < 0 {
		writeErr(w, http.StatusBadRequest, "invalid index")
		return
	}
	cfg, _ := s.ctrl.KCPConfig()
	if idx >= len(cfg.Endpoints) {
		writeErr(w, http.StatusNotFound, "endpoint not found")
		return
	}
	restart := false
	switch r.Method {
	case http.MethodPut:
		var req struct {
			Endpoint config.Endpoint `json:"endpoint"`
			Restart  bool            `json:"restart"`
		}
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.Endpoints[idx] = req.Endpoint
		restart = req.Restart
	case http.MethodDelete:
		cfg.Endpoints = append(cfg.Endpoints[:idx], cfg.Endpoints[idx+1:]...)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	raw, err := s.ctrl.SaveKCPConfig(cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var restartErr string
	if restart && len(cfg.Endpoints) > 0 {
		if rerr := s.ctrl.RestartKCP(); rerr != nil {
			restartErr = rerr.Error()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "config": cfg, "raw": string(raw), "restart_error": restartErr})
}

func (s *Server) handleBatchImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Entries     string `json:"entries"`
		PSK         string `json:"psk"`
		SNI         string `json:"sni"`
		Fingerprint string `json:"fingerprint"`
		TLSEnabled  *bool  `json:"tls_enabled"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, _ := s.ctrl.KCPConfig()
	if cfg.PSK == "" && strings.TrimSpace(req.PSK) != "" {
		cfg.PSK = strings.TrimSpace(req.PSK)
	}
	used := config.UsedPorts(&cfg)
	names := make(map[string]bool)
	for _, e := range cfg.Endpoints {
		names[e.Name] = true
	}
	uid, _ := config.GenerateUUID()
	tokens := strings.FieldsFunc(req.Entries, func(c rune) bool {
		return c == ',' || c == ';' || c == '\n' || c == '\r' || c == ' ' || c == '\t'
	})
	added := 0
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		name, addr, ok := strings.Cut(tok, "=")
		if !ok {
			addr = tok
			name = fmt.Sprintf("node-%d", len(cfg.Endpoints)+1)
		}
		name = strings.TrimSpace(name)
		addr = strings.TrimSpace(addr)
		if names[name] {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("节点名称 %q 已存在", name))
			return
		}
		names[name] = true
		vp := config.NextFreePort(used, 10811)
		hp := config.NextFreePort(used, 10821)
		ep := config.Endpoint{
			Name:       name,
			ServerAddr: addr,
			VLESS:      &config.VLESSInbound{Listen: fmt.Sprintf("127.0.0.1:%d", vp), UUID: uid},
			HTTP:       &config.HTTPInbound{Listen: fmt.Sprintf("127.0.0.1:%d", hp)},
		}
		if strings.TrimSpace(req.PSK) != "" && cfg.PSK != strings.TrimSpace(req.PSK) {
			ep.PSK = strings.TrimSpace(req.PSK)
		}
		sni := strings.TrimSpace(req.SNI)
		fp := strings.ToLower(strings.TrimSpace(req.Fingerprint))
		if req.TLSEnabled != nil || sni != "" || fp != "" {
			en := cfg.TLS.Enabled
			if req.TLSEnabled != nil {
				en = *req.TLSEnabled
			} else if sni != "" || fp != "" {
				en = true
			}
			ep.TLS = &config.TLSConfig{Enabled: en, SNI: sni, Fingerprint: fp}
		}
		cfg.Endpoints = append(cfg.Endpoints, ep)
		added++
	}
	if added == 0 {
		writeErr(w, http.StatusBadRequest, "请输入至少一个节点")
		return
	}
	raw, err := s.ctrl.SaveKCPConfig(cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "added": added, "config": cfg, "raw": string(raw)})
}

func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	psk, _ := config.GenerateHex(24)
	uid, _ := config.GenerateUUID()
	writeJSON(w, http.StatusOK, map[string]any{"psk": psk, "uuid": uid})
}

func (s *Server) handleInterfaces(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": platform.ListNetworkInterfaces()})
}

func (s *Server) handlePing(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Index   int    `json:"index"`
		Name    string `json:"name"`
		Mode    string `json:"mode"`
		TestURL string `json:"test_url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, _ := s.ctrl.KCPConfig()
	var target *config.Endpoint
	for i := range cfg.Endpoints {
		if req.Name != "" && cfg.Endpoints[i].Name == req.Name {
			target = &cfg.Endpoints[i]
			break
		}
	}
	if target == nil && req.Index >= 0 && req.Index < len(cfg.Endpoints) {
		target = &cfg.Endpoints[req.Index]
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, "endpoint not found")
		return
	}
	if req.Mode == "" {
		req.Mode = "auto"
	}
	writeJSON(w, http.StatusOK, s.ctrl.PingEndpoint(r.Context(), *target, req.Mode, req.TestURL))
}

func (s *Server) handlePingAll(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode    string `json:"mode"`
		TestURL string `json:"test_url"`
	}
	_ = decodeJSON(r, &req)
	writeJSON(w, http.StatusOK, map[string]any{"results": s.ctrl.PingAll(r.Context(), req.Mode, req.TestURL)})
}

// Keep unused import guard clean
var _ = filepath.Join
