package router

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"kcp-over-tcp-desktop/internal/config"
)

func TestRuleEngineMatching(t *testing.T) {
	kcpCfg := config.KCPConfig{
		Endpoints: []config.Endpoint{
			{Name: "jp", ServerAddr: "203.0.113.10:443"},
			{Name: "hk", ServerAddr: "node.example.com:443"},
		},
	}
	ds := config.DesktopSettings{
		Mode:       "rule",
		RulePreset: "bypass-cn",
		CustomRules: []config.RuleItem{
			{Type: "DOMAIN-SUFFIX", Payload: "openai.com", Target: "jp"},
			{Type: "DOMAIN-KEYWORD", Payload: "ads", Target: "REJECT"},
			{Type: "IP-CIDR", Payload: "198.51.100.0/24", Target: "DIRECT", NoRes: true},
		},
	}
	cn := []netip.Prefix{netip.MustParsePrefix("223.5.5.0/24")}
	rs := BuildRuleSet(kcpCfg, ds, cn)

	cases := []struct {
		host string
		ip   string
		want string
	}{
		{"203.0.113.10", "", "DIRECT"},       // loop prevention IP
		{"node.example.com", "", "DIRECT"},   // loop prevention domain
		{"192.168.1.1", "", "DIRECT"},        // private LAN
		{"api.openai.com", "", "jp"},         // custom rule override
		{"track.ads.test", "", "REJECT"},     // custom keyword reject
		{"198.51.100.42", "", "DIRECT"},      // custom CIDR direct
		{"www.bilibili.com", "", "DIRECT"},   // builtin CN domain
		{"example.cn", "", "DIRECT"},         // .cn suffix
		{"223.5.5.5", "", "DIRECT"},          // CN CIDR
		{"www.google.com", "", "PROXY"},      // fallback MATCH
	}
	for _, tc := range cases {
		var ip netip.Addr
		if tc.ip != "" {
			ip = netip.MustParseAddr(tc.ip)
		}
		got, rule := rs.Match(tc.host, ip)
		if got != tc.want {
			t.Errorf("Match(%q, %q) = %q (rule=%s), want %q", tc.host, tc.ip, got, rule, tc.want)
		}
	}
}

func TestMixedPortHTTPAndRouting(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct-ok"))
	}))
	defer origin.Close()

	srv := NewServer(t.TempDir(), config.NewLogBuffer(50), nil)
	ds := config.DesktopSettings{
		Mode:       "direct",
		RulePreset: "direct-all",
		MixedPort:  0,
	}
	if err := srv.Start(config.DefaultKCPConfig(), ds); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	st := srv.Status()
	pURL, _ := url.Parse("http://" + st.ListenAddr)
	cli := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL)}}
	resp, err := cli.Get(origin.URL)
	if err != nil {
		t.Fatalf("HTTP via mixed-port failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "direct-ok" {
		t.Fatalf("got %q, want direct-ok", body)
	}

	// Verify SOCKS5 handshake works on the exact same mixed-port!
	conn, err := net.Dial("tcp", st.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var rep [2]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep != [2]byte{0x05, 0x00} {
		t.Fatalf("SOCKS5 greeting failed: rep=%v err=%v", rep, err)
	}
}
