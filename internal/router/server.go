package router

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp-desktop/internal/config"
)

// ConnRecord records a recent routed connection for the UI connections view.
type ConnRecord struct {
	Time     string `json:"time"`
	Network  string `json:"network"`
	Target   string `json:"target"`
	Rule     string `json:"rule"`
	Action   string `json:"action"` // DIRECT, REJECT, or node name
	Error    string `json:"error,omitempty"`
}

// Status summarizes the built-in mixed-port rule router state.
type Status struct {
	Running     bool   `json:"running"`
	ListenAddr  string `json:"listen_addr"`
	Mode        string `json:"mode"`
	RulePreset  string `json:"rule_preset"`
	Selected    string `json:"selected_node"`
	RuleCount   int    `json:"rule_count"`
	CNCount     int    `json:"cn_cidr_count"`
	ActiveConns int64  `json:"active_conns"`
	TxBytes     uint64 `json:"tx_bytes"`
	RxBytes     uint64 `json:"rx_bytes"`
}

// Server is a lightweight pure-Go mixed HTTP/HTTPS-CONNECT + SOCKS5 rule-routing proxy.
// Zero external binaries required!
type Server struct {
	dataDir string
	logs    *config.LogBuffer

	mu         sync.RWMutex
	ln         net.Listener
	listenAddr string
	kcpCfg     config.KCPConfig
	ds         config.DesktopSettings
	rules      *RuleSet
	cnPrefixes []netip.Prefix
	pickBestFn func() string
	conns      []ConnRecord

	activeConns atomic.Int64
	txBytes     atomic.Uint64
	rxBytes     atomic.Uint64
}

func NewServer(dataDir string, logs *config.LogBuffer, pickBestFn func() string) *Server {
	cn := LoadCNPrefixes(dataDir)
	return &Server{
		dataDir:    dataDir,
		logs:       logs,
		cnPrefixes: cn,
		pickBestFn: pickBestFn,
		conns:      make([]ConnRecord, 0, 100),
	}
}

func (s *Server) ReloadCNPrefixes() int {
	cn := LoadCNPrefixes(s.dataDir)
	s.mu.Lock()
	s.cnPrefixes = cn
	s.rules = BuildRuleSet(s.kcpCfg, s.ds, s.cnPrefixes)
	s.mu.Unlock()
	return len(cn)
}

func (s *Server) UpdateConfig(kcpCfg config.KCPConfig, ds config.DesktopSettings) {
	s.mu.Lock()
	s.kcpCfg = kcpCfg
	s.ds = ds
	s.rules = BuildRuleSet(kcpCfg, ds, s.cnPrefixes)
	s.mu.Unlock()
}

func (s *Server) Start(kcpCfg config.KCPConfig, ds config.DesktopSettings) error {
	s.UpdateConfig(kcpCfg, ds)
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	host := "127.0.0.1"
	if ds.AllowLAN {
		host = "0.0.0.0"
	}
	addr := net.JoinHostPort(host, strconv.Itoa(ds.MixedPort))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.mu.Unlock()

	s.logs.Add("desktop", fmt.Sprintf("built-in Clash rule router listening on %s (mode=%s, preset=%s)", ln.Addr().String(), ds.Mode, ds.RulePreset))
	go s.acceptLoop(ln)
	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	s.listenAddr = ""
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (s *Server) Status() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rCount := 0
	if s.rules != nil {
		rCount = len(s.rules.Rules)
	}
	return Status{
		Running:     s.ln != nil,
		ListenAddr:  s.listenAddr,
		Mode:        s.ds.Mode,
		RulePreset:  s.ds.RulePreset,
		Selected:    s.ds.SelectedNode,
		RuleCount:   rCount,
		CNCount:     len(s.cnPrefixes),
		ActiveConns: s.activeConns.Load(),
		TxBytes:     s.txBytes.Load(),
		RxBytes:     s.rxBytes.Load(),
	}
}

func (s *Server) RecentConns(limit int) []ConnRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit >= len(s.conns) {
		out := make([]ConnRecord, len(s.conns))
		copy(out, s.conns)
		return out
	}
	out := make([]ConnRecord, limit)
	copy(out, s.conns[len(s.conns)-limit:])
	return out
}

func (s *Server) recordConn(rec ConnRecord) {
	s.mu.Lock()
	if len(s.conns) >= 120 {
		copy(s.conns, s.conns[1:])
		s.conns[len(s.conns)-1] = rec
	} else {
		s.conns = append(s.conns, rec)
	}
	s.mu.Unlock()
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(c)
	}
}

type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func (s *Server) handleConn(raw net.Conn) {
	defer raw.Close()
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)

	br := bufio.NewReader(raw)
	b, err := br.Peek(1)
	if err != nil {
		return
	}
	pc := &peekConn{Conn: raw, r: br}
	if b[0] == 0x05 {
		s.handleSOCKS5(pc)
	} else {
		s.handleHTTP(pc)
	}
}

func (s *Server) resolveRoute(host string, port string) (action string, ruleDesc string, node *config.Endpoint) {
	s.mu.RLock()
	rs := s.rules
	kcpCfg := s.kcpCfg
	selected := s.ds.SelectedNode
	s.mu.RUnlock()

	if rs == nil {
		return "DIRECT", "DEFAULT", nil
	}
	var dstIP netip.Addr
	if parsed, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
		dstIP = parsed.Unmap()
	}
	target, ruleDesc := rs.Match(host, dstIP)
	if target == "DIRECT" || target == "REJECT" {
		return target, ruleDesc, nil
	}
	if target == "PROXY" {
		target = selected
	}
	// Resolve specific node, group name, or "auto"
	ep := s.pickEndpoint(kcpCfg, target)
	if ep == nil {
		return "DIRECT", ruleDesc + " (no-node->DIRECT)", nil
	}
	return ep.Name, ruleDesc, ep
}

func (s *Server) pickEndpoint(kcpCfg config.KCPConfig, want string) *config.Endpoint {
	usable := func(e config.Endpoint) bool {
		return (e.HTTP != nil && e.HTTP.Listen != "") || (e.SOCKS5 != nil && e.SOCKS5.Listen != "")
	}
	var candidates []config.Endpoint
	for _, ep := range kcpCfg.Endpoints {
		if usable(ep) {
			candidates = append(candidates, ep)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	if want == "" || strings.EqualFold(want, "auto") || want == "♻️ Auto" || want == "🚀 FakeTCP" {
		if s.pickBestFn != nil {
			bestName := s.pickBestFn()
			for i := range candidates {
				if candidates[i].Name == bestName {
					return &candidates[i]
				}
			}
		}
		return &candidates[0]
	}
	for i := range candidates {
		if candidates[i].Name == want {
			return &candidates[i]
		}
	}
	// Check if want matches a group name
	for i := range candidates {
		if strings.EqualFold(strings.TrimSpace(candidates[i].Group), strings.TrimSpace(want)) {
			return &candidates[i]
		}
	}
	return &candidates[0]
}

func normalizeLocalAddr(addr string) string {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if h == "" || h == "0.0.0.0" || h == "::" {
		return net.JoinHostPort("127.0.0.1", p)
	}
	return addr
}

func (s *Server) dialUpstream(ctx context.Context, targetAddr string, node *config.Endpoint) (net.Conn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	if node == nil {
		return d.DialContext(ctx, "tcp", targetAddr)
	}
	// Prefer local HTTP proxy upstream (supports CONNECT and optional Basic auth cleanly).
	if node.HTTP != nil && node.HTTP.Listen != "" {
		upAddr := normalizeLocalAddr(node.HTTP.Listen)
		up, err := d.DialContext(ctx, "tcp", upAddr)
		if err != nil {
			return nil, err
		}
		var reqBuf strings.Builder
		fmt.Fprintf(&reqBuf, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
		if node.HTTP.Username != "" {
			cred := base64.StdEncoding.EncodeToString([]byte(node.HTTP.Username + ":" + node.HTTP.Password))
			fmt.Fprintf(&reqBuf, "Proxy-Authorization: Basic %s\r\n", cred)
		}
		reqBuf.WriteString("\r\n")
		if _, err := up.Write([]byte(reqBuf.String())); err != nil {
			_ = up.Close()
			return nil, err
		}
		br := bufio.NewReader(up)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			_ = up.Close()
			return nil, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			_ = up.Close()
			return nil, fmt.Errorf("upstream HTTP CONNECT %d", resp.StatusCode)
		}
		return &peekConn{Conn: up, r: br}, nil
	}
	// Fallback to local SOCKS5 upstream.
	if node.SOCKS5 != nil && node.SOCKS5.Listen != "" {
		return DialViaSOCKS5(ctx, d, normalizeLocalAddr(node.SOCKS5.Listen), targetAddr, node.SOCKS5.Username, node.SOCKS5.Password)
	}
	return nil, errors.New("node has no local HTTP/SOCKS5 inbound for rule router")
}

// DialViaSOCKS5 dials targetAddr through a local SOCKS5 proxy (optional RFC 1929 auth).
func DialViaSOCKS5(ctx context.Context, d *net.Dialer, proxyAddr, targetAddr, user, pass string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	up, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	methods := []byte{0x05, 0x01, 0x00}
	if user != "" {
		methods = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := up.Write(methods); err != nil {
		_ = up.Close()
		return nil, err
	}
	var authRep [2]byte
	if _, err := io.ReadFull(up, authRep[:]); err != nil {
		_ = up.Close()
		return nil, errors.New("socks5 upstream auth negotiation failed")
	}
	switch authRep[1] {
	case 0x00:
		// no auth
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			_ = up.Close()
			return nil, errors.New("socks5 credentials too long")
		}
		var ab bytes.Buffer
		ab.WriteByte(0x01)
		ab.WriteByte(byte(len(user)))
		ab.WriteString(user)
		ab.WriteByte(byte(len(pass)))
		ab.WriteString(pass)
		if _, err := up.Write(ab.Bytes()); err != nil {
			_ = up.Close()
			return nil, err
		}
		var subRep [2]byte
		if _, err := io.ReadFull(up, subRep[:]); err != nil || subRep[1] != 0x00 {
			_ = up.Close()
			return nil, errors.New("socks5 upstream username/password auth failed")
		}
	default:
		_ = up.Close()
		return nil, fmt.Errorf("socks5 upstream unsupported auth method %d", authRep[1])
	}
	var req bytes.Buffer
	req.Write([]byte{0x05, 0x01, 0x00})
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			req.WriteByte(0x01)
			a := ip.As4()
			req.Write(a[:])
		} else {
			req.WriteByte(0x04)
			a := ip.As16()
			req.Write(a[:])
		}
	} else {
		req.WriteByte(0x03)
		req.WriteByte(byte(len(host)))
		req.WriteString(host)
	}
	_ = binary.Write(&req, binary.BigEndian, uint16(port))
	if _, err := up.Write(req.Bytes()); err != nil {
		_ = up.Close()
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(up, hdr[:]); err != nil || hdr[1] != 0x00 {
		_ = up.Close()
		return nil, fmt.Errorf("socks5 upstream connect failed (rep=%d)", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(up, ln[:]); err != nil {
			_ = up.Close()
			return nil, err
		}
		skip = int(ln[0]) + 2
	}
	if _, err := io.CopyN(io.Discard, up, int64(skip)); err != nil {
		_ = up.Close()
		return nil, err
	}
	return up, nil
}

func (s *Server) relay(client, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, client)
		s.txBytes.Add(uint64(n))
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, upstream)
		s.rxBytes.Add(uint64(n))
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) handleHTTP(pc *peekConn) {
	req, err := http.ReadRequest(pc.r)
	if err != nil {
		return
	}
	targetAddr := req.Host
	if req.Method == http.MethodConnect {
		host, port, err := net.SplitHostPort(targetAddr)
		if err != nil {
			host = targetAddr
			port = "443"
			targetAddr = net.JoinHostPort(host, port)
		}
		action, ruleDesc, node := s.resolveRoute(host, port)
		rec := ConnRecord{Time: time.Now().Format("15:04:05"), Network: "TCP", Target: targetAddr, Rule: ruleDesc, Action: action}
		if action == "REJECT" {
			_, _ = io.WriteString(pc, "HTTP/1.1 403 Forbidden\r\n\r\n")
			s.recordConn(rec)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		up, err := s.dialUpstream(ctx, targetAddr, node)
		cancel()
		if err != nil {
			rec.Error = err.Error()
			s.recordConn(rec)
			_, _ = io.WriteString(pc, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		s.recordConn(rec)
		_, _ = io.WriteString(pc, "HTTP/1.1 200 Connection Established\r\n\r\n")
		s.relay(pc, up)
		return
	}

	// Plain HTTP proxy request
	host, port, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
		port = "80"
		targetAddr = net.JoinHostPort(host, port)
	}
	action, ruleDesc, node := s.resolveRoute(host, port)
	rec := ConnRecord{Time: time.Now().Format("15:04:05"), Network: "HTTP", Target: targetAddr, Rule: ruleDesc, Action: action}
	if action == "REJECT" {
		_, _ = io.WriteString(pc, "HTTP/1.1 403 Forbidden\r\n\r\n")
		s.recordConn(rec)
		return
	}
	if node != nil && node.HTTP != nil && node.HTTP.Listen != "" {
		// Forward plain HTTP request directly to node's local HTTP proxy.
		up, err := net.DialTimeout("tcp", normalizeLocalAddr(node.HTTP.Listen), 8*time.Second)
		if err != nil {
			rec.Error = err.Error()
			s.recordConn(rec)
			_, _ = io.WriteString(pc, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		s.recordConn(rec)
		req.Header.Del("Proxy-Connection")
		if node.HTTP.Username != "" {
			cred := base64.StdEncoding.EncodeToString([]byte(node.HTTP.Username + ":" + node.HTTP.Password))
			req.Header.Set("Proxy-Authorization", "Basic "+cred)
		}
		if err := req.WriteProxy(up); err != nil {
			return
		}
		s.relay(pc, up)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	up, err := s.dialUpstream(ctx, targetAddr, node)
	cancel()
	if err != nil {
		rec.Error = err.Error()
		s.recordConn(rec)
		_, _ = io.WriteString(pc, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer up.Close()
	s.recordConn(rec)
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	if err := req.Write(up); err != nil {
		return
	}
	s.relay(pc, up)
}

func (s *Server) handleSOCKS5(pc *peekConn) {
	var verN [2]byte
	if _, err := io.ReadFull(pc, verN[:]); err != nil || verN[0] != 0x05 {
		return
	}
	methods := make([]byte, verN[1])
	if _, err := io.ReadFull(pc, methods); err != nil {
		return
	}
	if _, err := pc.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	var hdr [4]byte
	if _, err := io.ReadFull(pc, hdr[:]); err != nil || hdr[1] != 0x01 {
		_, _ = pc.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err := io.ReadFull(pc, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03:
		var ln [1]byte
		if _, err := io.ReadFull(pc, ln[:]); err != nil {
			return
		}
		buf := make([]byte, ln[0])
		if _, err := io.ReadFull(pc, buf); err != nil {
			return
		}
		host = string(buf)
	case 0x04:
		var ip6 [16]byte
		if _, err := io.ReadFull(pc, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		return
	}
	var pbuf [2]byte
	if _, err := io.ReadFull(pc, pbuf[:]); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(pbuf[:])))
	targetAddr := net.JoinHostPort(host, port)

	action, ruleDesc, node := s.resolveRoute(host, port)
	rec := ConnRecord{Time: time.Now().Format("15:04:05"), Network: "SOCKS5", Target: targetAddr, Rule: ruleDesc, Action: action}
	if action == "REJECT" {
		_, _ = pc.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		s.recordConn(rec)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	up, err := s.dialUpstream(ctx, targetAddr, node)
	cancel()
	if err != nil {
		rec.Error = err.Error()
		s.recordConn(rec)
		_, _ = pc.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	s.recordConn(rec)
	_, _ = pc.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	s.relay(pc, up)
}
