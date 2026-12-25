package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"kcp-over-tcp-desktop/internal/app"
)

func TestDesktopWebUICSRFAndRoutingAPI(t *testing.T) {
	dir := t.TempDir()
	ctrl, err := app.New(dir, "127.0.0.1:0", "test-v0.1")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ctrl, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	defer ctrl.StopAll()

	base := srv.URL()
	do := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var r io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, base+strings.TrimPrefix(path, "/"), r)
		req.Header.Set("X-KCP-Token", srv.csrfToken)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// CSRF protection check
	resp, err := http.Post(base+"api/logs/clear", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", resp.StatusCode)
	}

	// Batch import nodes
	code, imp := do(http.MethodPost, "/api/kcp/batch-import", map[string]any{
		"entries": "jp=jp.example.com,hk=203.0.113.20:443",
		"psk":     "0123456789abcdef0123456789abcdef",
		"sni":     "www.microsoft.com",
	})
	if code != http.StatusOK || int(imp["added"].(float64)) != 2 {
		t.Fatalf("batch-import failed (%d): %v", code, imp)
	}

	// Batch parse Clash rules
	code, rulesRes := do(http.MethodPost, "/api/rules/parse-batch", map[string]any{
		"text": "DOMAIN-SUFFIX,openai.com,PROXY\nDOMAIN-SUFFIX,bilibili.com,DIRECT\n",
	})
	if code != http.StatusOK || int(rulesRes["added"].(float64)) != 2 {
		t.Fatalf("parse-batch failed (%d): %v", code, rulesRes)
	}

	// Switch mode & active node
	if code, _ := do(http.MethodPost, "/api/control/mode", map[string]any{"mode": "global"}); code != http.StatusOK {
		t.Fatalf("mode switch failed: %d", code)
	}
	if code, _ := do(http.MethodPost, "/api/control/select", map[string]any{"node": "jp"}); code != http.StatusOK {
		t.Fatalf("select node failed: %d", code)
	}
	if code, st := do(http.MethodGet, "/api/status", nil); code != http.StatusOK {
		t.Fatalf("status failed: %d", code)
	} else {
		settings := st["settings"].(map[string]any)
		if settings["mode"] != "global" || settings["selected_node"] != "jp" {
			t.Fatalf("unexpected settings state: %v", settings)
		}
		kcpSt := st["kcp"].(map[string]any)
		if kcpSt["recommended_version"] != "v1.7.1" {
			t.Fatalf("expected recommended_version=v1.7.1, got %v", kcpSt["recommended_version"])
		}
	}

	// List host network interfaces (multi-NIC support)
	if code, ifResp := do(http.MethodGet, "/api/tools/interfaces", nil); code != http.StatusOK {
		t.Fatalf("interfaces endpoint failed: %d (%v)", code, ifResp)
	}

	// Update v1.7.1 KCP/TLS/interface options via JSON API
	code, cfgResp := do(http.MethodGet, "/api/kcp/config", nil)
	if code != http.StatusOK {
		t.Fatalf("get kcp config failed: %d", code)
	}
	cfgObj := cfgResp["config"].(map[string]any)
	cfgObj["interface"] = "Ethernet 2"
	cfgObj["stripe_conns"] = 3
	tlsObj := cfgObj["tls"].(map[string]any)
	tlsObj["enabled"] = false
	tlsObj["fingerprint"] = "safari"
	kcpObj := cfgObj["kcp"].(map[string]any)
	kcpObj["max_bandwidth_mbps"] = 2500
	kcpObj["auto_fec"] = true
	kcpObj["auto_tune"] = true
	kcpObj["fec_memory_path"] = "none"

	code, putResp := do(http.MethodPut, "/api/kcp/config", map[string]any{"config": cfgObj, "restart": false})
	if code != http.StatusOK {
		t.Fatalf("put kcp config failed (%d): %v", code, putResp)
	}
	rawYAML := putResp["raw"].(string)
	for _, want := range []string{"interface: Ethernet 2", "stripe_conns: 3", "enabled: false", "fingerprint: safari", "max_bandwidth_mbps: 2500", "fec_memory_path: none"} {
		if !strings.Contains(rawYAML, want) {
			t.Fatalf("expected %q in saved YAML:\n%s", want, rawYAML)
		}
	}

	// Reject invalid fingerprint in raw YAML
	badYAML := strings.Replace(rawYAML, "fingerprint: safari", "fingerprint: invalid-fp", 1)
	if code, _ := do(http.MethodPut, "/api/kcp/config", map[string]any{"raw": badYAML}); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid fingerprint in raw YAML, got %d", code)
	}
}
