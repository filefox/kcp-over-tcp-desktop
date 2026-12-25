(() => {
  const CSRF = document.querySelector('meta[name="kcp-csrf"]')?.content || "";
  const $ = (id) => document.getElementById(id);

  let state = null;
  let kcpCfg = null;
  let kcpRawYAML = "";
  let logEntries = [];
  let logSource = null;

  const titles = {
    dashboard: ["运行总览", "内置 Clash 风格规则分流、Windows 系统代理与 FakeTCP 节点管理"],
    nodes: ["节点管理", "添加、编辑、删除、批量导入 FakeTCP 节点、节点独立调优与延迟测速"],
    rules: ["分流规则", "配置绕过大陆 / 全局代理预设、自定义 Clash 规则与查看命中连接"],
    settings: ["设置", "配置混合端口、系统代理、多网卡绑定与 kcp-over-tcp v1.7.1 全局参数"],
    logs: ["实时日志", "统一查看 kcp-over-tcp 核心（含 StreamFEC/Brutal STATS）与内置分流路由器日志"],
  };

  function toast(msg, kind = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), kind === "err" ? 4200 : 2500);
  }
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtBytes = (n) => {
    n = Number(n || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(2)} MB`;
    return `${(n / 1024 ** 3).toFixed(2)} GB`;
  };
  const intOrZero = (val) => {
    const n = parseInt(String(val ?? "").trim(), 10);
    return Number.isFinite(n) && n > 0 ? n : 0;
  };
  const parseStripeValue = (v) => {
    const s = String(v ?? "").trim().toLowerCase();
    if (!s || s === "auto") return "auto";
    const n = parseInt(s, 10);
    return Number.isFinite(n) && n >= 1 && n <= 8 ? n : "auto";
  };

  async function api(path, opts = {}) {
    const headers = Object.assign({ "X-KCP-Token": CSRF }, opts.headers || {});
    if (opts.body && typeof opts.body === "object") {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, Object.assign({}, opts, { headers }));
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    return data;
  }

  async function openExternal(url) {
    try { await api("/api/control/open-url", { method: "POST", body: { url } }); }
    catch (e) { toast(e.message, "err"); }
  }

  // Theme
  if (localStorage.getItem("kcpd_theme") === "light") document.body.classList.add("light");
  $("btn-theme").onclick = () => {
    document.body.classList.toggle("light");
    localStorage.setItem("kcpd_theme", document.body.classList.contains("light") ? "light" : "dark");
  };

  // Tabs
  function switchTab(tab) {
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    const [t, sub] = titles[tab] || titles.dashboard;
    $("page-title").textContent = t;
    $("page-subtitle").textContent = sub;
    if (tab === "nodes" || tab === "settings") {
      loadKCPConfig();
      if (tab === "settings") loadInterfaces();
    }
    if (tab === "rules") { renderRules(); loadConns(); }
    if (tab === "logs") renderLogs();
  }
  document.querySelectorAll(".nav-item").forEach((b) => b.onclick = () => switchTab(b.dataset.tab));
  $("btn-goto-nodes").onclick = () => switchTab("nodes");
  $("btn-dash-add-node").onclick = () => { switchTab("nodes"); setTimeout(() => openNodeModal(-1), 60); };

  document.querySelectorAll("[data-copy]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await navigator.clipboard.writeText($(btn.dataset.copy).textContent.trim());
        toast("已复制");
      } catch { toast("复制失败", "err"); }
    };
  });

  function pingBadge(name, lats) {
    const p = (lats || {})[name];
    if (!p) return `<span class="ping-pill">未测</span>`;
    if (!p.ok) return `<span class="ping-pill fail" title="${esc(p.error)}">超时</span>`;
    const isProxy = p.method === "http-proxy" || p.method === "socks5-proxy";
    const cls = isProxy ? (p.latency_ms < 220 ? "fast" : (p.latency_ms < 600 ? "mid" : "slow")) : (p.latency_ms < 100 ? "fast" : (p.latency_ms < 240 ? "mid" : "slow"));
    return `<span class="ping-pill ${cls} mono" title="${esc(p.method)}">${p.latency_ms}ms</span>`;
  }

  async function refreshStatus() {
    try {
      state = await api("/api/status");
      renderStatus();
    } catch {}
  }

  function renderStatus() {
    if (!state) return;
    const { env, kcp, router: rt, sysproxy: sp, settings: ds, endpoints, latencies } = state;
    $("sidebar-version").textContent = (state.version || "Desktop").replace(/kcp-over-tcp-desktop\s*/, "");
    const running = rt.running && (kcp.state === "running" || endpoints.length === 0);
    const chip = $("sidebar-status");
    chip.className = `status-chip ${running ? "running" : ""}`;
    $("sidebar-status-text").textContent = running ? "运行中" : "已停止";
    $("btn-start-stop").textContent = rt.running ? "停止" : "启动";
    $("btn-start-stop").className = rt.running ? "btn btn-danger" : "btn btn-primary";

    document.querySelectorAll("#mode-switch button").forEach((b) => b.classList.toggle("active", b.dataset.mode === ds.mode));
    $("top-sysproxy").checked = !!sp.enabled;
    $("kpi-kcp-state").textContent = kcp.state === "running" ? "运行中" : (kcp.found ? (kcp.state === "error" ? "启动失败" : "已停止") : "未找到 exe");
    const verLabel = kcp.version_tag || "";
    if (kcp.pid) {
      $("kpi-kcp-meta").textContent = `${verLabel ? verLabel + " · " : ""}PID ${kcp.pid}`;
    } else if (kcp.state === "error" && kcp.error) {
      $("kpi-kcp-meta").textContent = kcp.error;
    } else if (kcp.found) {
      $("kpi-kcp-meta").textContent = verLabel ? `核心 ${verLabel} 就绪` : (kcp.binary_path || "核心就绪");
    } else {
      $("kpi-kcp-meta").textContent = "放置 kcp-over-tcp.exe 到程序目录";
    }
    $("kpi-sysproxy").textContent = sp.enabled ? "已开启" : "已关闭";
    $("kpi-mixed").textContent = `127.0.0.1:${ds.mixed_port}`;
    $("qp-http").textContent = `http://127.0.0.1:${ds.mixed_port}`;
    $("qp-socks").textContent = `socks5://127.0.0.1:${ds.mixed_port}`;
    $("kpi-conns").innerHTML = `${rt.active_conns || 0} <span class="unit">活跃</span>`;
    $("kpi-traffic").textContent = `Tx ${fmtBytes(rt.tx_bytes)} · Rx ${fmtBytes(rt.rx_bytes)}`;
    $("kpi-rules").textContent = String(rt.rule_count || 0);
    $("kpi-cn").textContent = `CN CIDR ${rt.cn_cidr_count || 0} 条`;
    $("nav-node-count").textContent = String((endpoints || []).length);

    if (!kcp.found) {
      $("pill-core-ver").className = "pill err";
      $("pill-core-ver").textContent = "缺少核心";
    } else if (kcp.update_recommended) {
      $("pill-core-ver").className = "pill warn";
      $("pill-core-ver").textContent = `核心 ${verLabel} (可升级)`;
    } else {
      $("pill-core-ver").className = "pill ok";
      $("pill-core-ver").textContent = verLabel ? `核心 ${verLabel}` : "核心就绪";
    }
    $("pill-admin").className = `pill ${env.is_admin ? "ok" : "warn"}`;
    $("pill-admin").textContent = env.is_admin ? "管理员权限" : "非管理员";
    $("pill-npcap").className = `pill ${env.npcap_installed ? "ok" : "err"}`;
    $("pill-npcap").textContent = env.npcap_supported ? (env.npcap_installed ? "Npcap 就绪" : "缺少 Npcap") : env.os;
    $("pill-fw").className = `pill ${env.firewall_service_ok ? "ok" : "warn"}`;
    $("pill-fw").textContent = env.firewall_service_ok ? "防火墙正常" : "防火墙告警";

    const banners = [];
    if (!kcp.found) {
      banners.push(`<div class="banner warn"><span>未检测到 <code>kcp-over-tcp.exe</code>，请下载 <strong>${esc(kcp.recommended_version || "v1.7.1")}</strong> 并放到程序同目录或在「设置」中指定路径。</span><button class="btn btn-sm btn-primary" id="btn-dl-core">下载核心</button></div>`);
    } else if (kcp.update_recommended) {
      banners.push(`<div class="banner warn"><span>当前核心版本为 <code>${esc(kcp.version_tag)}</code>，建议更新到 <strong>${esc(kcp.recommended_version)}</strong>（StreamFEC 滑窗纠错、4% XOR 保护与并发低延迟隔离）。</span><button class="btn btn-sm btn-primary" id="btn-dl-core">下载新版</button></div>`);
    }
    if (env.os === "windows" && env.npcap_supported && !env.npcap_installed) {
      banners.push(`<div class="banner error"><span>未检测到 Npcap（Windows FakeTCP 原始帧收发必需）。</span><button class="btn btn-sm btn-primary" id="btn-dl-npcap">下载 Npcap</button></div>`);
    }
    if (env.os === "windows" && !env.is_admin) {
      banners.push(`<div class="banner warn"><span>当前非管理员权限，FakeTCP 防火墙规则需要管理员权限。</span><button class="btn btn-sm btn-primary" id="btn-elev">以管理员重启</button></div>`);
    }
    $("banners").innerHTML = banners.join("");
    if ($("btn-elev")) $("btn-elev").onclick = async () => { await api("/api/control/elevate", { method: "POST" }); };
    if ($("btn-dl-core")) $("btn-dl-core").onclick = () => openExternal("https://github.com/filefox/kcp-over-tcp/releases/latest");
    if ($("btn-dl-npcap")) $("btn-dl-npcap").onclick = () => openExternal("https://npcap.com/#download");

    // Active node selector
    const sel = $("dash-active-node");
    const opts = [`<option value="auto">♻️ 自动优选（最低延迟）</option>`].concat(
      (endpoints || []).map((e) => `<option value="${esc(e.name)}">${esc(e.name)}${e.group ? " · " + esc(e.group) : ""}</option>`)
    );
    sel.innerHTML = opts.join("");
    sel.value = ds.selected_node || "auto";

    // Target rule dropdown
    const rtSel = $("new-rule-target");
    const curTarget = rtSel.value || "PROXY";
    rtSel.innerHTML = `<option value="PROXY">PROXY（走代理）</option><option value="DIRECT">DIRECT（直连）</option><option value="REJECT">REJECT（拦截）</option>` +
      (endpoints || []).map((e) => `<option value="${esc(e.name)}">${esc(e.name)}</option>`).join("");
    rtSel.value = curTarget;

    // Nodes tables
    const renderRows = (targetId, withEdit) => {
      const tb = $(targetId);
      if (!endpoints || !endpoints.length) {
        tb.innerHTML = `<tr><td colspan="5" class="empty-cell">暂无节点，点击「+ 添加节点」</td></tr>`;
        return;
      }
      tb.innerHTML = endpoints.map((ep, i) => {
        const badges = [];
        if (ep.http?.listen) badges.push(`<span class="badge-mini">HTTP ${esc(ep.http.listen.split(":").pop())}</span>`);
        if (ep.socks5?.listen) badges.push(`<span class="badge-mini">SOCKS5 ${esc(ep.socks5.listen.split(":").pop())}</span>`);
        if (ep.vless?.listen) badges.push(`<span class="badge-mini">VLESS ${esc(ep.vless.listen.split(":").pop())}</span>`);
        if (ep.tls && ep.tls.enabled === false) badges.push(`<span class="badge-mini">原生帧</span>`);
        if (ep.kcp?.max_bandwidth_mbps) badges.push(`<span class="badge-mini">≤${esc(ep.kcp.max_bandwidth_mbps)}M</span>`);
        else if (ep.kcp?.bandwidth_mbps) badges.push(`<span class="badge-mini">${esc(ep.kcp.bandwidth_mbps)}M</span>`);
        if (ep.stripe_conns !== undefined && ep.stripe_conns !== null) badges.push(`<span class="badge-mini">S:${esc(ep.stripe_conns)}</span>`);
        const isActive = ds.selected_node === ep.name;
        return `<tr>
          <td><strong>${esc(ep.name)}</strong>${isActive ? ` <span class="pill ok">当前</span>` : ""}${ep.group ? `<div><span class="group-tag">${esc(ep.group)}</span></div>` : ""}</td>
          <td class="mono">${esc(ep.server_addr)}</td>
          <td>${badges.join(" ") || "-"}</td>
          <td>${pingBadge(ep.name, latencies)}</td>
          <td><div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-ping="${i}" data-name="${esc(ep.name)}">测速</button>
            ${!isActive ? `<button class="btn btn-secondary btn-sm" data-sel="${esc(ep.name)}">选用</button>` : ""}
            ${withEdit ? `<button class="btn btn-secondary btn-sm" data-edit="${i}">编辑</button><button class="btn btn-danger btn-sm" data-del="${i}">删除</button>` : ""}
          </div></td>
        </tr>`;
      }).join("");
      tb.querySelectorAll("[data-ping]").forEach((b) => b.onclick = () => pingOne(Number(b.dataset.ping), b.dataset.name));
      tb.querySelectorAll("[data-sel]").forEach((b) => b.onclick = () => selectNode(b.dataset.sel));
      tb.querySelectorAll("[data-edit]").forEach((b) => b.onclick = () => openNodeModal(Number(b.dataset.edit)));
      tb.querySelectorAll("[data-del]").forEach((b) => b.onclick = () => delNode(Number(b.dataset.del)));
    };
    renderRows("dash-nodes-body", false);
    renderRows("nodes-list-body", true);

    // Sync desktop settings fields when not actively editing
    const activeTag = document.activeElement?.tagName;
    if (activeTag !== "INPUT" && activeTag !== "SELECT" && activeTag !== "TEXTAREA") {
      $("rule-preset").value = ds.rule_preset;
      $("rule-mode").value = ds.mode;
      $("set-mixed-port").value = ds.mixed_port;
      $("set-allow-lan").value = String(!!ds.allow_lan);
      $("set-kcp-bin").value = ds.kcp_binary_path || "";
      $("set-bypass").value = ds.proxy_bypass || "";
      $("set-delay-url").value = ds.delay_test_url || "";
      $("set-autostart-core").checked = !!ds.auto_start_core;
      $("set-autostart").disabled = !env.autostart_supported;
      $("set-autostart").checked = !!env.autostart_enabled;
      $("set-autostart-lbl").textContent = env.autostart_supported ? (env.autostart_enabled ? "已开启" : "未开启") : "仅 Windows 支持";
    }
  }

  // Controls
  $("btn-start-stop").onclick = async () => {
    try {
      if (state?.router?.running) {
        await api("/api/control/stop", { method: "POST" });
        toast("已停止（系统代理已自动关闭）");
      } else {
        await api("/api/control/start", { method: "POST" });
        toast("启动完成");
      }
    } catch (e) { toast(e.message, "err"); }
    refreshStatus();
  };
  document.querySelectorAll("#mode-switch button").forEach((b) => {
    b.onclick = async () => {
      try { await api("/api/control/mode", { method: "POST", body: { mode: b.dataset.mode } }); toast("分流模式已切换"); refreshStatus(); }
      catch (e) { toast(e.message, "err"); }
    };
  });
  $("top-sysproxy").onchange = async (e) => {
    try {
      await api("/api/control/sysproxy", { method: "POST", body: { enabled: e.target.checked } });
      toast(e.target.checked ? "Windows 系统代理已开启" : "Windows 系统代理已关闭");
      refreshStatus();
    } catch (err) { e.target.checked = !e.target.checked; toast(err.message, "err"); }
  };
  $("dash-active-node").onchange = (e) => selectNode(e.target.value);
  async function selectNode(name) {
    try { await api("/api/control/select", { method: "POST", body: { node: name } }); toast("已切换出站节点：" + name); refreshStatus(); }
    catch (e) { toast(e.message, "err"); }
  }
  async function pingOne(idx, name) {
    toast(`正在测速 ${name}...`);
    try {
      const r = await api("/api/tools/ping", { method: "POST", body: { index: idx, name, mode: "auto" } });
      toast(r.ok ? `${r.name}: ${r.latency_ms}ms (${r.method})` : `${r.name} 失败: ${r.error}`, r.ok ? "ok" : "err");
      refreshStatus();
    } catch (e) { toast(e.message, "err"); }
  }
  async function pingAll() {
    toast("正在并发检测所有节点延迟...");
    try {
      const d = await api("/api/tools/ping-all", { method: "POST", body: { mode: "auto" } });
      const ok = (d.results || []).filter((r) => r.ok).length;
      toast(`测速完成：${ok}/${(d.results || []).length} 可达`);
      refreshStatus();
    } catch (e) { toast(e.message, "err"); }
  }
  $("btn-dash-ping-all").onclick = pingAll;
  $("btn-nodes-ping-all").onclick = pingAll;
  $("btn-open-dir").onclick = () => api("/api/control/open-dir", { method: "POST" }).catch((e) => toast(e.message, "err"));

  // Interfaces list for multi-NIC binding
  async function loadInterfaces() {
    try {
      const d = await api("/api/tools/interfaces");
      const list = d.interfaces || [];
      $("nic-list").innerHTML = list.map((it) => {
        const label = [it.name, (it.addrs || []).slice(0, 2).join(", ")].filter(Boolean).join(" — ");
        return `<option value="${esc(it.name)}">${esc(label)}</option>`;
      }).join("");
    } catch {}
  }

  // KCP Config & Nodes CRUD
  function populateKCPSettingsForm(cfg) {
    if (!cfg) return;
    $("kcp-psk").value = cfg.psk || "";
    $("kcp-cipher").value = cfg.cipher || "auto";
    $("kcp-tls-enabled").checked = cfg.tls?.enabled !== false;
    $("kcp-sni").value = cfg.tls?.sni || "www.microsoft.com";
    $("kcp-fingerprint").value = cfg.tls?.fingerprint || "chrome";
    $("kcp-mode").value = cfg.kcp?.mode || "brutal";
    $("kcp-stripe").value = String(cfg.stripe_conns ?? "auto");
    $("kcp-bw").value = cfg.kcp?.bandwidth_mbps ?? 0;
    $("kcp-max-bw").value = cfg.kcp?.max_bandwidth_mbps || "";
    $("kcp-auto-tune").checked = cfg.kcp?.auto_tune !== false;
    $("kcp-auto-fec").checked = cfg.kcp?.auto_fec !== false;
    $("kcp-interface").value = cfg.interface || "";
    $("kcp-mtu").value = cfg.kcp?.mtu || 1350;
    $("kcp-conn-num").value = cfg.conn_num || 1;
    $("kcp-sndwnd").value = cfg.kcp?.sndwnd || 4096;
    $("kcp-rcvwnd").value = cfg.kcp?.rcvwnd || 4096;
    $("kcp-data-shards").value = cfg.kcp?.data_shards ?? 10;
    $("kcp-parity-shards").value = cfg.kcp?.parity_shards ?? 3;
    $("kcp-burst-kb").value = cfg.kcp?.brutal_burst_kb || 48;
    $("kcp-max-loss").value = cfg.kcp?.brutal_max_loss ?? 0.50;
    $("kcp-dns-refresh").value = cfg.dns_refresh_interval || "60s";
    $("kcp-keepalive").value = cfg.keepalive_interval || "20s";
    $("kcp-fec-mem").value = cfg.kcp?.fec_memory_path || "";
    $("kcp-local-ip").value = cfg.local_ip || "";
    $("kcp-gw-mac").value = cfg.gateway_mac || "";
    $("kcp-verify-checksum").checked = cfg.verify_checksum !== false;
  }

  async function loadKCPConfig() {
    try {
      const d = await api("/api/kcp/config");
      kcpCfg = d.config;
      kcpRawYAML = d.raw || "";
      $("nodes-cfg-path").textContent = d.path;
      populateKCPSettingsForm(kcpCfg);
      if (document.activeElement !== $("raw-yaml-editor")) {
        $("raw-yaml-editor").value = kcpRawYAML;
      }
    } catch {}
  }

  async function openNodeModal(idx) {
    if (!kcpCfg) await loadKCPConfig();
    $("node-idx").value = String(idx);
    $("node-modal-title").textContent = idx >= 0 ? "编辑节点" : "新增节点";
    const advBox = $("node-adv-box");
    if (idx >= 0 && kcpCfg?.endpoints?.[idx]) {
      const ep = kcpCfg.endpoints[idx];
      $("node-name").value = ep.name || "";
      $("node-group").value = ep.group || "";
      $("node-addr").value = ep.server_addr || "";
      $("node-psk").value = ep.psk || "";
      $("node-http").value = ep.http?.listen || "";
      $("node-socks5").value = ep.socks5?.listen || "";
      $("node-vless").value = ep.vless?.listen || "";
      $("node-uuid").value = ep.vless?.uuid || "";

      if (ep.tls) {
        $("node-tls-mode").value = ep.tls.enabled ? "on" : "off";
        $("node-sni").value = ep.tls.sni || "";
        $("node-fp").value = ep.tls.fingerprint || "";
      } else {
        $("node-tls-mode").value = "inherit";
        $("node-sni").value = "";
        $("node-fp").value = "";
      }
      $("node-cipher").value = ep.cipher || "";
      $("node-stripe").value = (ep.stripe_conns !== undefined && ep.stripe_conns !== null) ? String(ep.stripe_conns) : "";
      $("node-bw").value = ep.kcp?.bandwidth_mbps || "";
      $("node-max-bw").value = ep.kcp?.max_bandwidth_mbps || "";
      $("node-burst-kb").value = ep.kcp?.brutal_burst_kb || "";
      $("node-sndwnd").value = ep.kcp?.sndwnd || "";
      $("node-rcvwnd").value = ep.kcp?.rcvwnd || "";
      advBox.open = Boolean(ep.tls || ep.cipher || ep.stripe_conns !== undefined || ep.kcp);
    } else {
      const used = new Set((kcpCfg?.endpoints || []).flatMap((e) => [e.http?.listen, e.socks5?.listen, e.vless?.listen]).filter(Boolean).map((a) => Number(a.split(":").pop())));
      const free = (start) => { while (used.has(start)) start++; used.add(start); return start; };
      const g = await api("/api/tools/generate").catch(() => ({ uuid: "" }));
      $("node-name").value = "";
      $("node-group").value = "";
      $("node-addr").value = "";
      $("node-psk").value = "";
      $("node-http").value = `127.0.0.1:${free(10821)}`;
      $("node-socks5").value = "";
      $("node-vless").value = `127.0.0.1:${free(10811)}`;
      $("node-uuid").value = g.uuid || "";
      $("node-tls-mode").value = "inherit";
      $("node-sni").value = "";
      $("node-fp").value = "";
      $("node-cipher").value = "";
      $("node-stripe").value = "";
      $("node-bw").value = "";
      $("node-max-bw").value = "";
      $("node-burst-kb").value = "";
      $("node-sndwnd").value = "";
      $("node-rcvwnd").value = "";
      advBox.open = false;
    }
    $("node-modal").classList.remove("hidden");
  }
  const closeNode = () => $("node-modal").classList.add("hidden");
  $("btn-add-node").onclick = () => openNodeModal(-1);
  $("node-close").onclick = closeNode;
  $("node-cancel").onclick = closeNode;
  $("btn-gen-uuid").onclick = async () => { $("node-uuid").value = (await api("/api/tools/generate")).uuid; };
  $("btn-gen-psk").onclick = async () => { $("kcp-psk").value = (await api("/api/tools/generate")).psk; $("kcp-psk").type = "text"; };

  $("node-form").onsubmit = async (e) => {
    e.preventDefault();
    const idx = Number($("node-idx").value);
    // Preserve unedited fields (e.g. forward, auth credentials, extra kcp/tls fields) when editing.
    const base = (idx >= 0 && kcpCfg?.endpoints?.[idx]) ? JSON.parse(JSON.stringify(kcpCfg.endpoints[idx])) : {};
    const ep = Object.assign(base, {
      name: $("node-name").value.trim(),
      group: $("node-group").value.trim(),
      server_addr: $("node-addr").value.trim(),
      psk: $("node-psk").value.trim(),
      cipher: $("node-cipher").value.trim(),
    });

    const stripeVal = $("node-stripe").value.trim();
    if (stripeVal === "") delete ep.stripe_conns;
    else ep.stripe_conns = parseStripeValue(stripeVal);

    const tlsMode = $("node-tls-mode").value;
    const sni = $("node-sni").value.trim();
    const fp = $("node-fp").value.trim();
    if (tlsMode === "inherit" && !sni && !fp) {
      delete ep.tls;
    } else {
      const enabled = tlsMode === "off" ? false : (tlsMode === "on" ? true : (kcpCfg?.tls?.enabled !== false));
      ep.tls = Object.assign({}, base.tls || {}, { enabled });
      if (sni) ep.tls.sni = sni; else delete ep.tls.sni;
      if (fp) ep.tls.fingerprint = fp; else delete ep.tls.fingerprint;
    }

    const epKCP = Object.assign({}, base.kcp || {});
    const setOrDelInt = (obj, key, raw) => {
      const n = intOrZero(raw);
      if (n > 0) obj[key] = n; else delete obj[key];
    };
    setOrDelInt(epKCP, "bandwidth_mbps", $("node-bw").value);
    setOrDelInt(epKCP, "max_bandwidth_mbps", $("node-max-bw").value);
    setOrDelInt(epKCP, "brutal_burst_kb", $("node-burst-kb").value);
    setOrDelInt(epKCP, "sndwnd", $("node-sndwnd").value);
    setOrDelInt(epKCP, "rcvwnd", $("node-rcvwnd").value);
    if (Object.keys(epKCP).length > 0) ep.kcp = epKCP; else delete ep.kcp;

    const httpListen = $("node-http").value.trim();
    if (httpListen) ep.http = Object.assign({}, base.http || {}, { listen: httpListen }); else delete ep.http;
    const socksListen = $("node-socks5").value.trim();
    if (socksListen) ep.socks5 = Object.assign({}, base.socks5 || {}, { listen: socksListen }); else delete ep.socks5;
    const vlessListen = $("node-vless").value.trim();
    if (vlessListen) ep.vless = { listen: vlessListen, uuid: $("node-uuid").value.trim() }; else delete ep.vless;

    try {
      await api(idx >= 0 ? `/api/kcp/endpoints/${idx}` : "/api/kcp/endpoints", { method: idx >= 0 ? "PUT" : "POST", body: { endpoint: ep } });
      closeNode(); toast("节点已保存"); loadKCPConfig(); refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  };

  async function delNode(idx) {
    if (!confirm("确定删除该节点吗？")) return;
    try { await api(`/api/kcp/endpoints/${idx}`, { method: "DELETE" }); toast("已删除"); loadKCPConfig(); refreshStatus(); }
    catch (e) { toast(e.message, "err"); }
  }

  // Batch import nodes
  const closeBatch = () => $("batch-modal").classList.add("hidden");
  $("btn-batch-import").onclick = () => $("batch-modal").classList.remove("hidden");
  $("batch-close").onclick = closeBatch;
  $("batch-cancel").onclick = closeBatch;
  $("batch-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api("/api/kcp/batch-import", { method: "POST", body: { entries: $("batch-entries").value, psk: $("batch-psk").value.trim(), sni: $("batch-sni").value.trim() } });
      closeBatch(); toast(`已导入 ${r.added} 个节点`); loadKCPConfig(); refreshStatus();
    } catch (err) { toast(err.message, "err"); }
  };

  // Rules
  function renderRules() {
    const rules = state?.settings?.custom_rules || [];
    const tb = $("rules-body");
    if (!rules.length) {
      tb.innerHTML = `<tr><td colspan="4" class="empty-cell">暂无自定义规则（内置预设规则已生效）</td></tr>`;
      return;
    }
    tb.innerHTML = rules.map((r, i) => `<tr>
      <td><span class="badge-mini">${esc(r.type)}</span></td>
      <td class="mono">${esc(r.payload)}</td>
      <td><span class="pill ${r.target === "DIRECT" ? "ok" : (r.target === "REJECT" ? "err" : "warn")}">${esc(r.target)}</span></td>
      <td style="text-align:right"><button class="btn btn-danger btn-sm" data-del-rule="${i}">删除</button></td>
    </tr>`).join("");
    tb.querySelectorAll("[data-del-rule]").forEach((b) => b.onclick = async () => {
      const ds = Object.assign({}, state.settings);
      ds.custom_rules = ds.custom_rules.filter((_, idx) => idx !== Number(b.dataset.delRule));
      await api("/api/settings", { method: "PUT", body: ds });
      await refreshStatus(); renderRules();
    });
  }

  $("add-rule-form").onsubmit = async (e) => {
    e.preventDefault();
    const ds = Object.assign({}, state.settings);
    const rule = { type: $("new-rule-type").value, payload: $("new-rule-payload").value.trim(), target: $("new-rule-target").value };
    ds.custom_rules = [rule, ...(ds.custom_rules || [])];
    try {
      await api("/api/settings", { method: "PUT", body: ds });
      $("new-rule-payload").value = "";
      toast("规则已添加并实时生效");
      await refreshStatus(); renderRules();
    } catch (err) { toast(err.message, "err"); }
  };
  $("btn-save-rule-preset").onclick = async () => {
    const ds = Object.assign({}, state.settings, { rule_preset: $("rule-preset").value, mode: $("rule-mode").value });
    try { await api("/api/settings", { method: "PUT", body: ds }); toast("分流策略已更新"); refreshStatus(); }
    catch (e) { toast(e.message, "err"); }
  };
  $("btn-update-cn").onclick = async () => {
    toast("正在下载最新 CN IP CIDR 列表...");
    try { const r = await api("/api/rules/update-cn", { method: "POST" }); toast(`已更新 ${r.count} 条 CN IP 段`); refreshStatus(); }
    catch (e) { toast(e.message, "err"); }
  };

  const closeRulesM = () => $("rules-modal").classList.add("hidden");
  $("btn-batch-rules").onclick = () => $("rules-modal").classList.remove("hidden");
  $("rules-close").onclick = closeRulesM;
  $("rules-cancel").onclick = closeRulesM;
  $("rules-batch-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const r = await api("/api/rules/parse-batch", { method: "POST", body: { text: $("rules-batch-text").value } });
      closeRulesM(); $("rules-batch-text").value = "";
      toast(`已导入 ${r.added} 条规则`); await refreshStatus(); renderRules();
    } catch (err) { toast(err.message, "err"); }
  };

  async function loadConns() {
    try {
      const d = await api("/api/conns");
      const list = (d.connections || []).slice().reverse();
      $("conns-body").innerHTML = list.length ? list.map((c) => `<tr>
        <td class="mono muted">${esc(c.time)}</td>
        <td><span class="badge-mini">${esc(c.network)}</span></td>
        <td class="mono">${esc(c.target)}</td>
        <td class="muted mono">${esc(c.rule)}</td>
        <td><span class="pill ${c.action === "DIRECT" ? "ok" : (c.action === "REJECT" ? "err" : "warn")}">${esc(c.action)}</span></td>
      </tr>`).join("") : `<tr><td colspan="5" class="empty-cell">暂无连接记录</td></tr>`;
    } catch {}
  }
  $("btn-refresh-conns").onclick = loadConns;

  // Settings
  $("btn-save-desktop-settings").onclick = async () => {
    const ds = Object.assign({}, state.settings, {
      mixed_port: Number($("set-mixed-port").value) || 7897,
      allow_lan: $("set-allow-lan").value === "true",
      kcp_binary_path: $("set-kcp-bin").value.trim(),
      proxy_bypass: $("set-bypass").value.trim(),
      delay_test_url: $("set-delay-url").value.trim(),
      auto_start_core: $("set-autostart-core").checked,
    });
    try { await api("/api/settings", { method: "PUT", body: ds }); toast("桌面设置已保存"); refreshStatus(); }
    catch (e) { toast(e.message, "err"); }
  };
  $("set-autostart").onchange = async (e) => {
    try { await api("/api/control/autostart", { method: "POST", body: { enabled: e.target.checked } }); toast(e.target.checked ? "已开启开机自启" : "已关闭开机自启"); refreshStatus(); }
    catch (err) { e.target.checked = !e.target.checked; toast(err.message, "err"); }
  };

  async function saveKCPSettings(restart) {
    if (!kcpCfg) await loadKCPConfig();
    const maxLossRaw = parseFloat($("kcp-max-loss").value);
    const next = Object.assign({}, kcpCfg, {
      psk: $("kcp-psk").value.trim(),
      cipher: $("kcp-cipher").value,
      interface: $("kcp-interface").value.trim(),
      local_ip: $("kcp-local-ip").value.trim(),
      gateway_mac: $("kcp-gw-mac").value.trim(),
      verify_checksum: $("kcp-verify-checksum").checked,
      keepalive_interval: $("kcp-keepalive").value.trim() || "20s",
      dns_refresh_interval: $("kcp-dns-refresh").value.trim() || "60s",
      conn_num: Math.max(1, intOrZero($("kcp-conn-num").value) || 1),
      stripe_conns: parseStripeValue($("kcp-stripe").value),
      tls: Object.assign({}, kcpCfg.tls || {}, {
        enabled: $("kcp-tls-enabled").checked,
        sni: $("kcp-sni").value.trim(),
        fingerprint: $("kcp-fingerprint").value,
      }),
      kcp: Object.assign({}, kcpCfg.kcp || {}, {
        mode: $("kcp-mode").value,
        mtu: intOrZero($("kcp-mtu").value) || 1350,
        sndwnd: intOrZero($("kcp-sndwnd").value) || 4096,
        rcvwnd: intOrZero($("kcp-rcvwnd").value) || 4096,
        data_shards: intOrZero($("kcp-data-shards").value),
        parity_shards: intOrZero($("kcp-parity-shards").value),
        auto_fec: $("kcp-auto-fec").checked,
        fec_memory_path: $("kcp-fec-mem").value.trim(),
        auto_tune: $("kcp-auto-tune").checked,
        bandwidth_mbps: intOrZero($("kcp-bw").value),
        max_bandwidth_mbps: intOrZero($("kcp-max-bw").value),
        brutal_burst_kb: intOrZero($("kcp-burst-kb").value) || 48,
        brutal_max_loss: Number.isFinite(maxLossRaw) ? maxLossRaw : 0.50,
      }),
    });
    try {
      const r = await api("/api/kcp/config", { method: "PUT", body: { config: next, restart } });
      if (restart) {
        toast(r.restart_error ? `已保存，但重启失败: ${r.restart_error}` : "已保存并重启核心", r.restart_error ? "err" : "ok");
      } else {
        toast("全局配置已保存");
      }
      loadKCPConfig(); refreshStatus();
    } catch (e) { toast(e.message, "err"); }
  }
  $("btn-save-kcp-settings").onclick = () => saveKCPSettings(true);
  $("btn-save-kcp-only").onclick = () => saveKCPSettings(false);

  // Raw YAML editor
  $("btn-reload-raw-yaml").onclick = async () => { await loadKCPConfig(); $("raw-yaml-editor").value = kcpRawYAML; toast("已重新加载 client.yaml"); };
  async function saveRawYAML(restart) {
    try {
      const r = await api("/api/kcp/config", { method: "PUT", body: { raw: $("raw-yaml-editor").value, restart } });
      if (restart) {
        toast(r.restart_error ? `YAML 已保存，但重启失败: ${r.restart_error}` : "YAML 已保存并重启核心", r.restart_error ? "err" : "ok");
      } else {
        toast("YAML 已校验并保存");
      }
      loadKCPConfig(); refreshStatus();
    } catch (e) { toast(e.message, "err"); }
  }
  $("btn-save-raw-yaml").onclick = () => saveRawYAML(false);
  $("btn-save-raw-yaml-restart").onclick = () => saveRawYAML(true);

  // Logs
  function renderLogs() {
    const src = $("log-src").value, lvl = $("log-lvl").value, kw = $("log-kw").value.trim().toLowerCase();
    const items = logEntries.filter((e) => (src === "all" || e.source === src) && (lvl === "all" || e.level === lvl) && (!kw || e.message.toLowerCase().includes(kw)));
    const el = $("log-viewer");
    el.innerHTML = items.slice(-500).map((e) => `<div class="log-line ${esc(e.level)}"><span class="log-time">${esc(e.time ? new Date(e.time).toLocaleTimeString() : "")}</span><span class="log-src">${esc(e.source)}</span>${esc(e.message)}</div>`).join("") || `<div class="muted">暂无日志</div>`;
    el.scrollTop = el.scrollHeight;
  }
  async function initLogs() {
    try { logEntries = (await api("/api/logs?limit=300")).entries || []; renderLogs(); } catch {}
    if (logSource) logSource.close();
    logSource = new EventSource("/api/logs/stream");
    logSource.onmessage = (ev) => {
      try {
        logEntries.push(JSON.parse(ev.data));
        if (logEntries.length > 1500) logEntries = logEntries.slice(-1500);
        if ($("tab-logs").classList.contains("active")) renderLogs();
      } catch {}
    };
  }
  $("log-src").onchange = renderLogs;
  $("log-lvl").onchange = renderLogs;
  $("log-kw").oninput = renderLogs;
  $("btn-clear-logs").onclick = async () => { await api("/api/logs/clear", { method: "POST" }); logEntries = []; renderLogs(); };

  // Boot
  const initTab = new URLSearchParams(location.search).get("tab");
  if (initTab && titles[initTab]) switchTab(initTab);
  refreshStatus().then(() => { if (initTab === "rules") { renderRules(); loadConns(); } });
  loadKCPConfig();
  loadInterfaces();
  initLogs();
  setInterval(refreshStatus, 1500);
})();
