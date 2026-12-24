package router

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kcp-over-tcp-desktop/internal/config"
)

// CompiledRule represents a parsed Clash-style rule ready for fast matching.
type CompiledRule struct {
	Raw       string
	Type      string
	Payload   string
	Target    string // "PROXY", "DIRECT", "REJECT", or node/group name
	Prefix    netip.Prefix
	NoResolve bool
}

// RuleSet holds the active compiled rules plus optional CN CIDR prefixes.
type RuleSet struct {
	Mode        string
	Preset      string
	Rules       []CompiledRule
	CNPrefixes  []netip.Prefix
	DefaultDest string // "PROXY" or "DIRECT"
}

var privatePrefixes = mustPrefixes(
	"127.0.0.0/8",
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"169.254.0.0/16",
	"100.64.0.0/10",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
)

// Built-in common Chinese domains so bypass-cn works offline out of the box.
var builtinCNDomains = []string{
	"cn",
	"baidu.com", "bdstatic.com", "bdimg.com",
	"qq.com", "tencent.com", "gtimg.com", "wechat.com", "weixin.qq.com", "qcloud.com", "myqcloud.com",
	"taobao.com", "tmall.com", "alicdn.com", "alipay.com", "aliyun.com", "aliyuncs.com", "1688.com", "tbcache.com",
	"jd.com", "360buyimg.com", "jdcloud.com",
	"bilibili.com", "bilivideo.com", "hdslb.com", "biliapi.net",
	"163.com", "126.com", "126.net", "netease.com",
	"sina.com.cn", "weibo.com", "weibocdn.com",
	"zhihu.com", "zhimg.com",
	"douyin.com", "bytedance.com", "byteimg.com", "toutiao.com", "ixigua.com",
	"meituan.com", "dianping.com", "pinduoduo.com", "yangkeduo.com",
	"xiaomi.com", "mi.com", "miui.com",
	"huawei.com", "vmall.com",
	"iqiyi.com", "youku.com", "mgtv.com", "csdn.net", "gitee.com",
	"apple.com.cn", "icloud.com.cn", "bing.com",
}

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func normalizeTarget(t string) string {
	u := strings.TrimSpace(t)
	switch strings.ToUpper(u) {
	case "PROXY", "🚀 FAKETCP", "♻️ AUTO", "AUTO":
		return "PROXY"
	case "DIRECT":
		return "DIRECT"
	case "REJECT":
		return "REJECT"
	default:
		return u
	}
}

func compileOne(ruleType, payload, target string, noRes bool) (CompiledRule, bool) {
	rt := strings.ToUpper(strings.TrimSpace(ruleType))
	pl := strings.TrimSpace(payload)
	tg := normalizeTarget(target)
	if rt == "" || pl == "" || tg == "" {
		return CompiledRule{}, false
	}
	cr := CompiledRule{
		Raw:       fmt.Sprintf("%s,%s,%s", rt, pl, target),
		Type:      rt,
		Payload:   strings.ToLower(pl),
		Target:    tg,
		NoResolve: noRes,
	}
	if rt == "IP-CIDR" || rt == "IP-CIDR6" {
		p, err := netip.ParsePrefix(pl)
		if err != nil {
			return CompiledRule{}, false
		}
		cr.Prefix = p
	}
	return cr, true
}

// ParseRuleLine parses a classic Clash rule string like "DOMAIN-SUFFIX,google.com,PROXY".
func ParseRuleLine(line string) (config.RuleItem, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return config.RuleItem{}, false
	}
	parts := strings.Split(line, ",")
	if len(parts) < 3 {
		return config.RuleItem{}, false
	}
	item := config.RuleItem{
		Type:    strings.ToUpper(strings.TrimSpace(parts[0])),
		Payload: strings.TrimSpace(parts[1]),
		Target:  strings.TrimSpace(parts[2]),
	}
	for _, opt := range parts[3:] {
		if strings.EqualFold(strings.TrimSpace(opt), "no-resolve") {
			item.NoRes = true
		}
	}
	return item, true
}

// LoadCNPrefixes loads optional local cn-cidr.txt (one CIDR per line) if present.
func LoadCNPrefixes(dataDir string) []netip.Prefix {
	path := filepath.Join(dataDir, "cn-cidr.txt")
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []netip.Prefix
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if p, err := netip.ParsePrefix(line); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// DownloadCNCIDRs fetches a compact public IPv4 China CIDR list into dataDir/cn-cidr.txt.
func DownloadCNCIDRs(ctx context.Context, dataDir string) (int, error) {
	urls := []string{
		"https://cdn.jsdelivr.net/gh/17mon/china_ip_list@master/china_ip_list.txt",
		"https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt",
	}
	cli := &http.Client{Timeout: 20 * time.Second}
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		resp, err := cli.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var valid []string
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if _, err := netip.ParsePrefix(line); err == nil {
				valid = append(valid, line)
			}
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK && len(valid) > 100 {
			if err := os.MkdirAll(dataDir, 0755); err != nil {
				return 0, err
			}
			dst := filepath.Join(dataDir, "cn-cidr.txt")
			if err := os.WriteFile(dst, []byte(strings.Join(valid, "\n")+"\n"), 0644); err != nil {
				return 0, err
			}
			return len(valid), nil
		}
		lastErr = fmt.Errorf("%s returned HTTP %d (%d entries)", u, resp.StatusCode, len(valid))
	}
	return 0, lastErr
}

// BuildRuleSet compiles loop-prevention, LAN bypass, user custom rules, and preset rules.
func BuildRuleSet(kcpCfg config.KCPConfig, ds config.DesktopSettings, cnPrefixes []netip.Prefix) *RuleSet {
	rs := &RuleSet{
		Mode:       ds.Mode,
		Preset:     ds.RulePreset,
		CNPrefixes: cnPrefixes,
	}

	// Always prevent proxy loops to FakeTCP servers & keep LAN/loopback direct.
	for _, ep := range kcpCfg.Endpoints {
		host, _, ip, err := config.ParseServerHost(ep.ServerAddr)
		if err != nil {
			continue
		}
		if ip.IsValid() {
			cidr := ip.String() + "/32"
			rt := "IP-CIDR"
			if ip.Is6() {
				cidr = ip.String() + "/128"
				rt = "IP-CIDR6"
			}
			if cr, ok := compileOne(rt, cidr, "DIRECT", true); ok {
				rs.Rules = append(rs.Rules, cr)
			}
		} else if host != "" {
			if cr, ok := compileOne("DOMAIN", host, "DIRECT", false); ok {
				rs.Rules = append(rs.Rules, cr)
			}
		}
	}
	for _, p := range privatePrefixes {
		rt := "IP-CIDR"
		if p.Addr().Is6() {
			rt = "IP-CIDR6"
		}
		rs.Rules = append(rs.Rules, CompiledRule{
			Raw:       rt + "," + p.String() + ",DIRECT,no-resolve",
			Type:      rt,
			Payload:   p.String(),
			Target:    "DIRECT",
			Prefix:    p,
			NoResolve: true,
		})
	}
	if cr, ok := compileOne("DOMAIN", "localhost", "DIRECT", false); ok {
		rs.Rules = append(rs.Rules, cr)
	}

	if ds.Mode == "direct" || ds.RulePreset == "direct-all" {
		rs.DefaultDest = "DIRECT"
		return rs
	}
	if ds.Mode == "global" || ds.RulePreset == "global-proxy" {
		rs.DefaultDest = "PROXY"
		return rs
	}

	// Rule mode: user custom rules first
	for _, item := range ds.CustomRules {
		if cr, ok := compileOne(item.Type, item.Payload, item.Target, item.NoRes); ok {
			rs.Rules = append(rs.Rules, cr)
		}
	}

	switch ds.RulePreset {
	case "custom-only":
		rs.DefaultDest = "DIRECT"
	default: // "bypass-cn"
		for _, dom := range builtinCNDomains {
			if cr, ok := compileOne("DOMAIN-SUFFIX", dom, "DIRECT", false); ok {
				cr.Raw = "GEOIP/CN-DOMAIN," + dom + ",DIRECT"
				rs.Rules = append(rs.Rules, cr)
			}
		}
		if len(cnPrefixes) > 0 {
			rs.Rules = append(rs.Rules, CompiledRule{
				Raw:       "GEOIP,CN,DIRECT",
				Type:      "GEOIP",
				Payload:   "cn",
				Target:    "DIRECT",
				NoResolve: true,
			})
		}
		rs.DefaultDest = "PROXY"
	}
	return rs
}

// Match returns (target, ruleDescription). Target is "DIRECT", "REJECT", "PROXY", or a node/group name.
func (rs *RuleSet) Match(host string, dstIP netip.Addr) (string, string) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !dstIP.IsValid() && h != "" {
		if parsed, err := netip.ParseAddr(h); err == nil {
			dstIP = parsed.Unmap()
		}
	} else if dstIP.IsValid() {
		dstIP = dstIP.Unmap()
	}

	for _, r := range rs.Rules {
		switch r.Type {
		case "DOMAIN":
			if h != "" && h == r.Payload {
				return r.Target, r.Raw
			}
		case "DOMAIN-SUFFIX":
			if h != "" && (h == r.Payload || strings.HasSuffix(h, "."+r.Payload)) {
				return r.Target, r.Raw
			}
		case "DOMAIN-KEYWORD":
			if h != "" && strings.Contains(h, r.Payload) {
				return r.Target, r.Raw
			}
		case "IP-CIDR", "IP-CIDR6":
			if dstIP.IsValid() && r.Prefix.Contains(dstIP) {
				return r.Target, r.Raw
			}
		case "GEOIP":
			if r.Payload == "cn" && dstIP.IsValid() && rs.isCNIP(dstIP) {
				return r.Target, r.Raw
			}
		}
	}
	return rs.DefaultDest, "MATCH," + rs.DefaultDest
}

func (rs *RuleSet) isCNIP(ip netip.Addr) bool {
	for _, p := range rs.CNPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
