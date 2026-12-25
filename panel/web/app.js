(() => {
  const $ = (id) => document.getElementById(id);
  let state = {
    protocols: [],
    nodes: [],
    currentSub: "uri",
    logSource: null,
    logPaused: false,
    shareNode: null,
  };

  function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n <= 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i++;
    }
    return `${v >= 100 || i === 0 ? v.toFixed(0) : v.toFixed(2)} ${units[i]}`;
  }

  function toLocalInput(unixSec) {
    if (!unixSec) return "";
    const d = new Date(unixSec * 1000);
    const pad = (x) => String(x).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function api(path, opts = {}) {
    return fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
  }

  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), 2600);
  }

  function formatUptime(sec) {
    if (!sec) return "-";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    return d > 0 ? `${d}天 ${h}小时` : `${h}小时 ${m}分`;
  }

  async function init() {
    const savedTheme = localStorage.getItem("sbui_theme");
    if (savedTheme) document.documentElement.setAttribute("data-theme", savedTheme);

    const res = await api("api/session");
    const data = await res.json();
    $("app-version").textContent = data.version || "v1.0.0";
    if (data.authenticated) {
      showApp();
    } else {
      showLogin();
    }
  }

  function showLogin() {
    stopLogStream();
    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  async function showApp() {
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    await loadProtocols();
    await Promise.all([loadStatus(), loadNodes(), loadSub()]);
  }

  async function loadProtocols() {
    const res = await api("api/protocols");
    if (!res.ok) return;
    const data = await res.json();
    state.protocols = data.protocols || [];
    const sel = $("node-protocol");
    sel.innerHTML = state.protocols
      .map((p) => `<option value="${escapeAttr(p.id)}">${escapeHtml(p.label)}</option>`)
      .join("");
  }

  async function loadStatus() {
    const res = await api("api/status");
    if (res.status === 401) return showLogin();
    if (!res.ok) return;
    const d = await res.json();
    const coreRunning = d.core?.running;
    const memText = d.sys?.mem_total_mb
      ? `${d.sys.mem_used_mb} / ${d.sys.mem_total_mb} MB (${d.sys.mem_percent.toFixed(0)}%)`
      : `Panel ${d.sys?.panel_mem_mb?.toFixed(1) || 0} MB`;

    const tr = d.traffic || {};
    $("stats-grid").innerHTML = `
      <div class="stat-card">
        <div class="stat-label">sing-box 状态</div>
        <div class="stat-value ${coreRunning ? "badge-ok" : "badge-bad"}">${coreRunning ? "运行中" : "已停止"}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">节点数量</div>
        <div class="stat-value">${d.node_count} <span class="muted" style="font-size:0.82rem">(启用 ${d.enabled_count ?? d.node_count})</span></div>
      </div>
      <div class="stat-card">
        <div class="stat-label">内存占用</div>
        <div class="stat-value" style="font-size:1.05rem">${memText}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">公网 IP</div>
        <div class="stat-value" style="font-size:1.05rem">${d.sys?.public_ip || "-"}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">总上行</div>
        <div class="stat-value" style="font-size:1.1rem">${formatBytes(tr.total_upload)}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">总下行</div>
        <div class="stat-value" style="font-size:1.1rem">${formatBytes(tr.total_download)}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">总流量</div>
        <div class="stat-value" style="font-size:1.1rem">${formatBytes(tr.total_bytes)}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">超额 / 停用</div>
        <div class="stat-value ${(tr.quota_disabled || d.disabled_count) ? "badge-bad" : ""}">${tr.quota_disabled || 0} / ${d.disabled_count || 0}</div>
      </div>
    `;
    $("core-info").innerHTML = `
      <div class="kv-item"><span>内核版本</span>${d.core?.version || "-"}</div>
      <div class="kv-item"><span>系统平台</span>${d.sys?.os}/${d.sys?.arch} (${d.sys?.num_cpu} vCPU)</div>
      <div class="kv-item"><span>运行时长</span>${formatUptime(d.sys?.uptime_sec)}</div>
      <div class="kv-item"><span>Caddy</span>${d.sys?.caddy_running ? "运行中" : "未运行"}</div>
      <div class="kv-item"><span>流量采集</span>${d.clash_api_enabled ? "Clash API 已启用" : "未启用 (平滑降级)"}</div>
      <div class="kv-item"><span>配置目录</span>${d.conf_dir || "-"}</div>
      <div class="kv-item"><span>运行模式</span>${d.mock_mode ? "Mock 测试模式" : "生产模式"}</div>
    `;
  }

  function toDateInput(unixSec) {
    if (!unixSec) return "";
    const d = new Date(unixSec * 1000);
    const pad = (x) => String(x).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function dateInputToUnix(dateStr) {
    if (!dateStr) return 0;
    const parts = dateStr.split("-").map(Number);
    if (parts.length !== 3 || parts.some(isNaN)) return 0;
    // End of selected day (local time 23:59:59)
    return Math.floor(new Date(parts[0], parts[1] - 1, parts[2], 23, 59, 59).getTime() / 1000);
  }

  function transportLabel(n) {
    if (n.protocol === "vless-reality") return "reality";
    if (n.protocol === "vless-http2-reality") return "h2+reality";
    if (n.protocol === "hysteria2" || n.protocol === "tuic" || n.protocol === "vmess-quic") return "quic";
    if (n.protocol === "socks") return "socks";
    if (n.network === "http") return "h2";
    return n.network || "tcp";
  }

  function protoBadgeClass(proto) {
    if (proto === "hysteria2" || proto === "tuic" || proto === "vmess-quic") return "proto-badge proto-quic";
    if (proto === "shadowsocks" || proto === "socks") return "proto-badge proto-ss";
    if (proto.endsWith("-tls")) return "proto-badge proto-stream";
    return "proto-badge";
  }

  function renderExpireBadge(expireAt) {
    if (!expireAt) return `<span class="status-pill pill-on">无限期</span>`;
    const nowSec = Math.floor(Date.now() / 1000);
    const dateStr = new Date(expireAt * 1000).toLocaleDateString();
    if (nowSec >= expireAt) {
      return `<span class="status-pill pill-quota" title="${escapeAttr(dateStr)}">已过期</span>`;
    }
    return `<span>${escapeHtml(dateStr)}</span>`;
  }

  async function apiGen(type, method = "") {
    const qs = new URLSearchParams({ type });
    if (method) qs.set("method", method);
    const res = await api(`api/utils/gen?${qs.toString()}`);
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new Error(d.error || "生成失败");
    }
    return res.json();
  }

  function renderNodesStats() {
    let up = 0, down = 0, enabled = 0, abnormal = 0;
    for (const n of state.nodes) {
      up += Number(n.upload) || 0;
      down += Number(n.download) || 0;
      if (n.enabled !== false && !n.disabled_by_quota) enabled++;
      if (n.enabled === false || n.disabled_by_quota) abnormal++;
    }
    $("nodes-stats").innerHTML = `
      <div class="nodes-stat-card">
        <div class="stat-label">总上传 / 总下载</div>
        <div class="stat-value">↑${formatBytes(up)} <span class="muted">/</span> ↓${formatBytes(down)}</div>
      </div>
      <div class="nodes-stat-card">
        <div class="stat-label">总用量</div>
        <div class="stat-value">${formatBytes(up + down)}</div>
      </div>
      <div class="nodes-stat-card">
        <div class="stat-label">入站数量</div>
        <div class="stat-value">${state.nodes.length} <span class="muted" style="font-size:0.8rem">(启用 ${enabled})</span></div>
      </div>
      <div class="nodes-stat-card">
        <div class="stat-label">异常 / 停用</div>
        <div class="stat-value ${abnormal > 0 ? "badge-bad" : ""}">${abnormal}</div>
      </div>
    `;
  }

  async function loadNodes() {
    const res = await api("api/nodes");
    if (res.status === 401) return showLogin();
    if (!res.ok) return;
    const d = await res.json();
    state.nodes = d.nodes || [];
    renderNodesStats();
    const tbody = $("nodes-tbody");
    if (state.nodes.length === 0) {
      tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:24px;">暂无节点，点击右上角「+ 添加节点」创建</td></tr>`;
      return;
    }
    tbody.innerHTML = state.nodes
      .map((n) => {
        const enabled = n.enabled !== false;
        const used = (Number(n.upload) || 0) + (Number(n.download) || 0);
        const quota = Number(n.quota_bytes) || 0;
        const quotaLabel = quota > 0 ? formatBytes(quota) : "无限";
        const pct = quota > 0 ? Math.min(100, Math.round((used / quota) * 100)) : 0;
        const progCls = quota > 0 && used >= quota ? "prog-danger" : pct >= 80 ? "prog-warn" : "prog-ok";
        const statusHint = n.disabled_by_quota
          ? ` <span class="status-pill pill-quota">超额</span>`
          : "";
        return `
      <tr>
        <td>
          <div class="row-actions-compact">
            <button class="btn-icon" title="编辑" data-action="edit" data-id="${escapeAttr(n.id)}">编辑</button>
            <button class="btn-icon" title="二维码分享" data-action="share" data-id="${escapeAttr(n.id)}">二维码</button>
            <button class="btn-icon" title="配额设置" data-action="quota" data-id="${escapeAttr(n.id)}">配额</button>
            <button class="btn-icon" title="重置流量" data-action="reset" data-id="${escapeAttr(n.id)}">重置</button>
            <button class="btn-icon danger" title="删除" data-action="del" data-id="${escapeAttr(n.id)}">删除</button>
          </div>
        </td>
        <td>
          <label class="switch" title="${enabled ? "点击停用" : "点击启用"}">
            <input type="checkbox" data-action="toggle-switch" data-id="${escapeAttr(n.id)}" ${enabled ? "checked" : ""}>
            <span class="slider"></span>
          </label>${statusHint}
        </td>
        <td><strong>${escapeHtml(n.tag)}</strong><div class="muted" style="font-size:0.75rem">${escapeHtml(n.id)}</div></td>
        <td><span class="${protoBadgeClass(n.protocol)}">${escapeHtml(n.protocol)}</span></td>
        <td class="port-mono">${n.port}</td>
        <td class="traffic-bar-wrap">
          <div class="traffic-nums">
            <span>↑${formatBytes(n.upload)} ↓${formatBytes(n.download)}</span>
            <span class="traffic-quota-tag">${quotaLabel}</span>
          </div>
          <div class="progress-track" style="width:100%"><div class="progress-fill ${progCls}" style="width:${quota > 0 ? pct : 0}%"></div></div>
        </td>
        <td><span class="trans-badge">${escapeHtml(transportLabel(n))}</span></td>
        <td>${renderExpireBadge(n.expire_at)}</td>
      </tr>`;
      })
      .join("");
  }

  async function loadSub() {
    const host = $("sub-host").value.trim();
    const qs = host ? `?host=${encodeURIComponent(host)}` : "";
    const res = await api(`api/sub/${state.currentSub}${qs}`);
    if (!res.ok) return;
    $("sub-preview").textContent = await res.text();
  }

  function startLogStream() {
    if (state.logSource || state.logPaused) return;
    const box = $("log-box");
    const es = new EventSource("api/logs/stream");
    es.onmessage = (e) => {
      if (state.logPaused) return;
      try {
        const lines = JSON.parse(e.data);
        box.textContent = lines.length ? lines.join("\n") : "(暂无日志输出)";
        box.scrollTop = box.scrollHeight;
      } catch (_) {}
    };
    es.onerror = () => {
      stopLogStream();
    };
    state.logSource = es;
  }

  function stopLogStream() {
    if (state.logSource) {
      state.logSource.close();
      state.logSource = null;
    }
  }

  const STREAM_PROTO_CONFIG = {
    "vmess-ws":               { base: "vmess",  networks: ["ws"],          showHostPath: true,  defaultTLS: false },
    "vmess-tcp":              { base: "vmess",  networks: ["tcp"],         showHostPath: false, defaultTLS: false },
    "vmess-http":             { base: "vmess",  networks: ["http"],        showHostPath: true,  defaultTLS: false },
    "vmess-quic":             { base: "vmess",  networks: ["quic"],        showHostPath: false, defaultTLS: false },
    "vmess-h2-tls":           { base: "vmess",  networks: ["http"],        showHostPath: true,  defaultTLS: true  },
    "vmess-ws-tls":           { base: "vmess",  networks: ["ws"],          showHostPath: true,  defaultTLS: true  },
    "vless-h2-tls":           { base: "vless",  networks: ["http"],        showHostPath: true,  defaultTLS: true  },
    "vless-ws-tls":           { base: "vless",  networks: ["ws"],          showHostPath: true,  defaultTLS: true  },
    "trojan-h2-tls":          { base: "trojan", networks: ["http"],        showHostPath: true,  defaultTLS: true  },
    "trojan-ws-tls":          { base: "trojan", networks: ["ws"],          showHostPath: true,  defaultTLS: true  },
    "vmess-httpupgrade-tls":  { base: "vmess",  networks: ["httpupgrade"], showHostPath: true,  defaultTLS: true  },
    "vless-httpupgrade-tls":  { base: "vless",  networks: ["httpupgrade"], showHostPath: true,  defaultTLS: true  },
    "trojan-httpupgrade-tls": { base: "trojan", networks: ["httpupgrade"], showHostPath: true,  defaultTLS: true  },
  };

  function renderProtocolFields(proto, isSwitch = false) {
    document.querySelectorAll(".proto-section").forEach((el) => el.classList.add("hidden"));
    const title = $("proto-section-title");
    if (proto === "vless-reality" || proto === "vless-http2-reality") {
      title.textContent = proto === "vless-http2-reality" ? "VLESS-HTTP2-REALITY 专属参数" : "VLESS-REALITY 专属参数";
      $("section-reality").classList.remove("hidden");
      if (isSwitch || !$("node-id").value) {
        $("f-reality-flow").value = proto === "vless-http2-reality" ? "" : "xtls-rprx-vision";
      }
    } else if (proto === "hysteria2") {
      title.textContent = "Hysteria2 专属参数";
      $("section-hysteria2").classList.remove("hidden");
    } else if (proto === "tuic") {
      title.textContent = "TUIC 专属参数";
      $("section-tuic").classList.remove("hidden");
    } else if (proto === "trojan") {
      title.textContent = "Trojan 专属参数";
      $("section-trojan").classList.remove("hidden");
    } else if (proto === "shadowsocks") {
      title.textContent = "Shadowsocks 专属参数";
      $("section-shadowsocks").classList.remove("hidden");
    } else if (proto === "socks") {
      title.textContent = "Socks 专属参数";
      $("section-socks").classList.remove("hidden");
    } else {
      const cfg = STREAM_PROTO_CONFIG[proto] || { base: "vmess", networks: ["ws"], showHostPath: true, defaultTLS: false };
      title.textContent = "传输与 TLS 参数";
      $("section-stream").classList.remove("hidden");

      const isTrojan = cfg.base === "trojan";
      const isVMess = cfg.base === "vmess";
      $("f-stream-uuid-wrap").classList.toggle("hidden", isTrojan);
      $("f-stream-pass-wrap").classList.toggle("hidden", !isTrojan);
      $("f-stream-aid-wrap").classList.toggle("hidden", !isVMess);

      const netSel = $("f-stream-network");
      const prevNet = netSel.value;
      netSel.innerHTML = cfg.networks.map((n) => `<option value="${n}">${n}</option>`).join("");
      if (!isSwitch && cfg.networks.includes(prevNet)) {
        netSel.value = prevNet;
      } else {
        netSel.value = cfg.networks[0];
      }

      $("f-stream-host-wrap").classList.toggle("hidden", !cfg.showHostPath);
      $("f-stream-path-wrap").classList.toggle("hidden", !cfg.showHostPath);
      if (isSwitch || !$("node-id").value) {
        $("f-stream-tls").checked = cfg.defaultTLS;
      }
    }
  }

  function openNodeModal(node = null) {
    $("modal-title").textContent = node ? "编辑节点" : "添加节点";
    $("node-id").value = node?.id || "";
    const proto = node?.protocol || (state.protocols[0]?.id || "tuic");
    $("node-protocol").value = proto;
    $("node-tag").value = node?.tag || "";
    $("node-listen").value = node?.listen || "";
    $("node-port").value = node?.port || Math.floor(15000 + Math.random() * 40000);
    $("node-enabled").checked = node ? node.enabled !== false : true;
    $("node-sniff").checked = node && typeof node.sniff === "boolean" ? node.sniff : true;
    $("node-quota-gb").value = node?.quota_bytes ? (node.quota_bytes / (1024 * 1024 * 1024)).toFixed(2) : "0";
    $("node-expire-date").value = toDateInput(node?.expire_at);
    $("node-reset-day").value = node?.reset_day || 0;

    // Reset all protocol-specific inputs first
    $("f-reality-uuid").value = "";
    $("f-reality-flow").value = proto === "vless-http2-reality" ? "" : "xtls-rprx-vision";
    $("f-reality-sni").value = "";
    $("f-reality-hs-server").value = "";
    $("f-reality-hs-port").value = "";
    $("f-reality-priv").value = "";
    $("f-reality-pub").value = "";
    $("f-reality-sid").value = "";
    $("f-reality-fp").value = "chrome";

    $("f-hy2-pass").value = "";
    $("f-hy2-sni").value = "";
    $("f-hy2-alpn").value = "";
    $("f-hy2-up").value = "";
    $("f-hy2-down").value = "";

    $("f-tuic-uuid").value = "";
    $("f-tuic-pass").value = "";
    $("f-tuic-cc").value = "bbr";
    $("f-tuic-alpn").value = "h3";
    $("f-tuic-sni").value = "";

    $("f-trojan-pass").value = "";
    $("f-trojan-sni").value = "";

    $("f-ss-method").value = "2022-blake3-aes-256-gcm";
    $("f-ss-pass").value = "";

    $("f-socks-user").value = "";
    $("f-socks-pass").value = "";

    const streamCfg = STREAM_PROTO_CONFIG[proto];
    $("f-stream-uuid").value = "";
    $("f-stream-pass").value = "";
    $("f-stream-aid").value = "0";
    $("f-stream-network").value = streamCfg ? streamCfg.networks[0] : "ws";
    $("f-stream-host").value = "";
    $("f-stream-path").value = "";
    $("f-stream-tls").checked = streamCfg ? streamCfg.defaultTLS : false;
    $("f-stream-sni").value = "";

    // Backfill when editing
    if (node) {
      if (proto === "vless-reality" || proto === "vless-http2-reality") {
        $("f-reality-uuid").value = node.uuid || "";
        $("f-reality-flow").value = node.flow || "";
        $("f-reality-sni").value = node.sni || "";
        $("f-reality-hs-server").value = node.handshake_server || "";
        $("f-reality-hs-port").value = node.handshake_port || "";
        $("f-reality-priv").value = node.private_key || "";
        $("f-reality-pub").value = node.public_key || "";
        $("f-reality-sid").value = node.short_id || "";
        $("f-reality-fp").value = node.fingerprint || "chrome";
      } else if (proto === "hysteria2") {
        $("f-hy2-pass").value = node.password || "";
        $("f-hy2-sni").value = node.sni || "";
        $("f-hy2-alpn").value = Array.isArray(node.alpn) ? node.alpn.join(",") : "";
        $("f-hy2-up").value = node.up_mbps || "";
        $("f-hy2-down").value = node.down_mbps || "";
      } else if (proto === "tuic") {
        $("f-tuic-uuid").value = node.uuid || "";
        $("f-tuic-pass").value = node.password || "";
        $("f-tuic-cc").value = node.congestion_control || "bbr";
        $("f-tuic-alpn").value = Array.isArray(node.alpn) && node.alpn.length ? node.alpn.join(",") : "h3";
        $("f-tuic-sni").value = node.sni || "";
      } else if (proto === "trojan") {
        $("f-trojan-pass").value = node.password || "";
        $("f-trojan-sni").value = node.sni || "";
      } else if (proto === "shadowsocks") {
        $("f-ss-method").value = node.method || "2022-blake3-aes-256-gcm";
        $("f-ss-pass").value = node.password || "";
      } else if (proto === "socks") {
        $("f-socks-user").value = node.username || "";
        $("f-socks-pass").value = node.password || "";
      } else {
        $("f-stream-uuid").value = node.uuid || "";
        $("f-stream-pass").value = node.password || "";
        $("f-stream-aid").value = node.alter_id || 0;
        $("f-stream-host").value = node.host || "";
        $("f-stream-path").value = node.path || "";
        $("f-stream-tls").checked = typeof node.tls_enabled === "boolean" ? node.tls_enabled : Boolean(node.tls);
        $("f-stream-sni").value = node.sni || "";
      }
    }

    renderProtocolFields(proto, false);
    if (node && streamCfg && node.network && streamCfg.networks.includes(node.network)) {
      $("f-stream-network").value = node.network;
    }
    $("node-modal").classList.remove("hidden");
  }

  function escapeHtml(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function escapeAttr(s) { return escapeHtml(s); }

  // Event bindings
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("login-error").classList.add("hidden");
    const res = await api("api/login", {
      method: "POST",
      body: JSON.stringify({ username: $("login-user").value.trim(), password: $("login-pass").value }),
    });
    const d = await res.json();
    if (!res.ok) {
      $("login-error").textContent = d.error || "登录失败";
      $("login-error").classList.remove("hidden");
      return;
    }
    showApp();
  });

  $("logout-btn").addEventListener("click", async () => {
    await api("api/logout", { method: "POST" });
    showLogin();
  });

  $("theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("sbui_theme", next);
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      $(`tab-${tab}`).classList.add("active");
      if (tab === "logs") startLogStream(); else stopLogStream();
      if (tab === "overview") loadStatus();
      if (tab === "nodes") loadNodes();
      if (tab === "subs") loadSub();
    });
  });

  document.querySelectorAll(".chip[data-sub]").forEach((chip) => {
    chip.addEventListener("click", () => {
      document.querySelectorAll(".chip[data-sub]").forEach((c) => c.classList.remove("active"));
      chip.classList.add("active");
      state.currentSub = chip.dataset.sub;
      loadSub();
    });
  });

  $("sub-host").addEventListener("change", loadSub);
  $("btn-copy-sub").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("sub-preview").textContent);
    toast("订阅内容已复制");
  });
  $("btn-sub-qr").addEventListener("click", () => {
    const host = $("sub-host").value.trim();
    const qs = host ? `?host=${encodeURIComponent(host)}` : "";
    const subUrl = new URL(`api/sub/${state.currentSub}${qs}`, window.location.href).href;
    state.shareNode = null;
    state.shareText = subUrl;
    $("share-title").textContent = `订阅链接二维码 (${state.currentSub})`;
    $("share-text").value = subUrl;
    const ecc = $("qr-ecc").value || "L";
    $("qr-img").src = `api/qr?text=${encodeURIComponent(subUrl)}&ecc=${encodeURIComponent(ecc)}&_t=${Date.now()}`;
    $("share-modal").classList.remove("hidden");
  });
  $("btn-dl-sub").addEventListener("click", () => {
    const ext = state.currentSub === "singbox" ? "json" : state.currentSub === "clash" ? "yaml" : "txt";
    const blob = new Blob([$("sub-preview").textContent], { type: "text/plain;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `sbui-sub.${ext}`;
    a.click();
  });

  $("btn-add-node").addEventListener("click", () => openNodeModal(null));
  $("btn-refresh-nodes").addEventListener("click", loadNodes);
  $("modal-close").addEventListener("click", () => $("node-modal").classList.add("hidden"));
  $("modal-cancel").addEventListener("click", () => $("node-modal").classList.add("hidden"));
  $("node-protocol").addEventListener("change", (e) => renderProtocolFields(e.target.value, true));

  // Utility generator buttons inside node modal
  $("btn-gen-port").addEventListener("click", async () => {
    try {
      const d = await apiGen("port");
      $("node-port").value = d.port || d.value;
    } catch (err) { toast(err.message); }
  });
  $("btn-gen-reality").addEventListener("click", async () => {
    try {
      const d = await apiGen("reality");
      $("f-reality-priv").value = d.private_key;
      $("f-reality-pub").value = d.public_key;
      toast("已生成新的 Reality 密钥对");
    } catch (err) { toast(err.message); }
  });
  $("btn-gen-ss").addEventListener("click", async () => {
    try {
      const method = $("f-ss-method").value;
      const d = await apiGen("ss2022", method);
      $("f-ss-pass").value = d.password || d.value;
    } catch (err) { toast(err.message); }
  });
  document.querySelectorAll("button[data-gen]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        const d = await apiGen(btn.dataset.gen);
        const target = $(btn.dataset.target);
        if (target) target.value = d.value || d.uuid || d.password || d.short_id || "";
      } catch (err) { toast(err.message); }
    });
  });
  function currentQRURL(node) {
    const ecc = $("qr-ecc").value || "L";
    if (!node) {
      const txt = state.shareText || $("share-text").value || "";
      return `api/qr?text=${encodeURIComponent(txt)}&ecc=${encodeURIComponent(ecc)}&_t=${Date.now()}`;
    }
    return `api/nodes/${encodeURIComponent(node.id)}/qr?ecc=${encodeURIComponent(ecc)}&_t=${Date.now()}`;
  }

  function openShareModal(node) {
    state.shareNode = node;
    state.shareText = node.share_url || "";
    $("share-title").textContent = `节点分享与二维码 — ${node.tag}`;
    $("share-text").value = node.share_url || "";
    $("qr-img").src = currentQRURL(node);
    $("share-modal").classList.remove("hidden");
  }

  function openQuotaModal(node) {
    $("quota-node-id").value = node.id;
    $("quota-title").textContent = `流量配额 — ${node.tag}`;
    $("quota-summary").textContent = `当前已用: ↑ ${formatBytes(node.upload)} / ↓ ${formatBytes(node.download)} / 合计 ${formatBytes((node.upload || 0) + (node.download || 0))}`;
    $("quota-gb").value = node.quota_bytes ? (node.quota_bytes / (1024 * 1024 * 1024)).toFixed(2) : "0";
    $("quota-expire").value = toLocalInput(node.expire_at);
    $("quota-reset-day").value = node.reset_day || 0;
    $("quota-modal").classList.remove("hidden");
  }

  $("share-close").addEventListener("click", () => $("share-modal").classList.add("hidden"));
  $("qr-ecc").addEventListener("change", () => {
    $("qr-img").src = currentQRURL(state.shareNode);
  });
  $("qr-dl-svg").addEventListener("click", async () => {
    const res = await api(currentQRURL(state.shareNode));
    if (!res.ok) return toast("二维码下载失败");
    const svgText = await res.text();
    const blob = new Blob([svgText], { type: "image/svg+xml;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${state.shareNode ? state.shareNode.tag : "sbui-sub"}.svg`;
    a.click();
  });
  $("qr-dl-png").addEventListener("click", async () => {
    const res = await api(currentQRURL(state.shareNode));
    if (!res.ok) return toast("二维码下载失败");
    const svgText = await res.text();
    const svgBlob = new Blob([svgText], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(svgBlob);
    const img = new Image();
    img.onload = () => {
      const size = 512;
      const canvas = document.createElement("canvas");
      canvas.width = size;
      canvas.height = size;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, size, size);
      ctx.imageSmoothingEnabled = false;
      ctx.drawImage(img, 0, 0, size, size);
      URL.revokeObjectURL(url);
      canvas.toBlob((pngBlob) => {
        if (!pngBlob) return toast("PNG 转换失败");
        const a = document.createElement("a");
        a.href = URL.createObjectURL(pngBlob);
        a.download = `${state.shareNode ? state.shareNode.tag : "sbui-sub"}.png`;
        a.click();
      }, "image/png");
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      toast("PNG 转换失败");
    };
    img.src = url;
  });
  $("share-copy").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("share-text").value);
    toast("分享链接已复制");
  });

  $("quota-close").addEventListener("click", () => $("quota-modal").classList.add("hidden"));
  $("quota-cancel").addEventListener("click", () => $("quota-modal").classList.add("hidden"));
  $("quota-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("quota-node-id").value;
    const gb = parseFloat($("quota-gb").value || "0");
    const quotaBytes = gb > 0 ? Math.round(gb * 1024 * 1024 * 1024) : 0;
    const expStr = $("quota-expire").value;
    const expireAt = expStr ? Math.floor(new Date(expStr).getTime() / 1000) : 0;
    const resetDay = parseInt($("quota-reset-day").value || "0", 10);
    const res = await api(`api/nodes/${encodeURIComponent(id)}/quota`, {
      method: "PUT",
      body: JSON.stringify({ quota_bytes: quotaBytes, expire_at: expireAt, reset_day: resetDay }),
    });
    const d = await res.json();
    if (!res.ok) return toast("保存配额失败: " + (d.error || ""));
    $("quota-modal").classList.add("hidden");
    toast("配额设置已保存");
    await Promise.all([loadNodes(), loadStatus()]);
  });
  $("quota-reset-btn").addEventListener("click", async () => {
    const id = $("quota-node-id").value;
    if (!id || !confirm("确定清零该节点的流量计数吗？")) return;
    const res = await api(`api/nodes/${encodeURIComponent(id)}/traffic/reset`, { method: "POST" });
    if (!res.ok) return toast("重置失败");
    $("quota-modal").classList.add("hidden");
    toast("流量已清零");
    await Promise.all([loadNodes(), loadStatus()]);
  });

  $("node-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("node-id").value;
    const proto = $("node-protocol").value;
    const gb = parseFloat($("node-quota-gb").value || "0");
    const quotaBytes = gb > 0 ? Math.round(gb * 1024 * 1024 * 1024) : 0;
    const expireAt = dateInputToUnix($("node-expire-date").value);
    const resetDay = parseInt($("node-reset-day").value || "0", 10);

    const payload = {
      protocol: proto,
      tag: $("node-tag").value.trim(),
      listen: $("node-listen").value.trim(),
      port: Number($("node-port").value),
      enabled: $("node-enabled").checked,
      sniff: $("node-sniff").checked,
      quota_bytes: quotaBytes,
      expire_at: expireAt,
      reset_day: resetDay,
    };

    const parseALPN = (str) =>
      String(str || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

    if (proto === "vless-reality" || proto === "vless-http2-reality") {
      payload.uuid = $("f-reality-uuid").value.trim();
      payload.flow = $("f-reality-flow").value;
      payload.sni = $("f-reality-sni").value.trim();
      payload.handshake_server = $("f-reality-hs-server").value.trim();
      const hp = parseInt($("f-reality-hs-port").value || "0", 10);
      if (hp > 0) payload.handshake_port = hp;
      payload.private_key = $("f-reality-priv").value.trim();
      payload.public_key = $("f-reality-pub").value.trim();
      payload.short_id = $("f-reality-sid").value.trim();
      payload.fingerprint = $("f-reality-fp").value;
    } else if (proto === "hysteria2") {
      payload.password = $("f-hy2-pass").value.trim();
      payload.sni = $("f-hy2-sni").value.trim();
      const alpn = parseALPN($("f-hy2-alpn").value);
      if (alpn.length) payload.alpn = alpn;
      const up = parseInt($("f-hy2-up").value || "0", 10);
      const down = parseInt($("f-hy2-down").value || "0", 10);
      if (up > 0) payload.up_mbps = up;
      if (down > 0) payload.down_mbps = down;
    } else if (proto === "tuic") {
      payload.uuid = $("f-tuic-uuid").value.trim();
      payload.password = $("f-tuic-pass").value.trim();
      payload.congestion_control = $("f-tuic-cc").value;
      const alpn = parseALPN($("f-tuic-alpn").value);
      if (alpn.length) payload.alpn = alpn;
      payload.sni = $("f-tuic-sni").value.trim();
    } else if (proto === "trojan") {
      payload.password = $("f-trojan-pass").value.trim();
      payload.sni = $("f-trojan-sni").value.trim();
    } else if (proto === "shadowsocks") {
      payload.method = $("f-ss-method").value;
      payload.password = $("f-ss-pass").value.trim();
    } else if (proto === "socks") {
      payload.username = $("f-socks-user").value.trim();
      payload.password = $("f-socks-pass").value.trim();
    } else {
      const cfg = STREAM_PROTO_CONFIG[proto];
      payload.uuid = $("f-stream-uuid").value.trim();
      payload.password = $("f-stream-pass").value.trim();
      payload.alter_id = parseInt($("f-stream-aid").value || "0", 10);
      payload.network = $("f-stream-network").value;
      if (!cfg || cfg.showHostPath) {
        payload.host = $("f-stream-host").value.trim();
        payload.path = $("f-stream-path").value.trim();
      }
      payload.tls_enabled = $("f-stream-tls").checked;
      payload.sni = $("f-stream-sni").value.trim();
    }

    const res = await api(id ? `api/nodes/${encodeURIComponent(id)}` : "api/nodes", {
      method: id ? "PUT" : "POST",
      body: JSON.stringify(payload),
    });
    const d = await res.json();
    if (!res.ok) {
      toast("保存失败: " + (d.error || res.status));
      return;
    }
    $("node-modal").classList.add("hidden");
    toast(id ? "节点已更新" : "节点已创建");
    await Promise.all([loadNodes(), loadStatus(), loadSub()]);
  });

  $("nodes-tbody").addEventListener("change", async (e) => {
    const input = e.target.closest('input[data-action="toggle-switch"]');
    if (!input) return;
    const id = input.dataset.id;
    const target = input.checked;
    input.disabled = true;
    const res = await api(`api/nodes/${encodeURIComponent(id)}/toggle`, {
      method: "POST",
      body: JSON.stringify({ enabled: target }),
    });
    input.disabled = false;
    if (res.ok) {
      toast(target ? "节点已启用" : "节点已停用");
      await Promise.all([loadNodes(), loadStatus(), loadSub()]);
    } else {
      const d = await res.json().catch(() => ({}));
      input.checked = !target;
      toast(d.error || "切换状态失败");
    }
  });

  $("nodes-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    const id = btn.dataset.id;
    const node = state.nodes.find((n) => n.id === id);
    if (!node) return;
    if (btn.dataset.action === "share") {
      openShareModal(node);
    } else if (btn.dataset.action === "quota") {
      openQuotaModal(node);
    } else if (btn.dataset.action === "reset") {
      if (!confirm(`确定重置节点 ${node.tag} 的流量统计吗？`)) return;
      const res = await api(`api/nodes/${encodeURIComponent(id)}/traffic/reset`, { method: "POST" });
      if (res.ok) {
        toast("流量已重置");
        await Promise.all([loadNodes(), loadStatus()]);
      } else {
        toast("重置失败");
      }
    } else if (btn.dataset.action === "edit") {
      openNodeModal(node);
    } else if (btn.dataset.action === "del") {
      if (!confirm(`确定删除节点 ${node.tag} (${node.id}) 吗？`)) return;
      const res = await api(`api/nodes/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (res.ok) {
        toast("节点已删除");
        await Promise.all([loadNodes(), loadStatus(), loadSub()]);
      } else {
        toast("删除失败");
      }
    }
  });

  $("btn-validate").addEventListener("click", async () => {
    const res = await api("api/core/validate", { method: "POST" });
    const d = await res.json();
    toast(res.ok ? "配置校验通过" : "校验失败: " + (d.error || ""));
  });
  $("btn-restart").addEventListener("click", async () => {
    const res = await api("api/core/restart", { method: "POST" });
    toast(res.ok ? "sing-box 已重启" : "重启失败");
    loadStatus();
  });

  $("btn-log-toggle").addEventListener("click", () => {
    state.logPaused = !state.logPaused;
    $("btn-log-toggle").textContent = state.logPaused ? "恢复流" : "暂停流";
    if (state.logPaused) stopLogStream(); else startLogStream();
  });
  $("btn-log-clear").addEventListener("click", () => { $("log-box").textContent = ""; });

  $("pass-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const res = await api("api/password", {
      method: "POST",
      body: JSON.stringify({ old_password: $("old-pass").value, new_password: $("new-pass").value }),
    });
    const d = await res.json();
    if (!res.ok) {
      toast("修改失败: " + (d.error || ""));
      return;
    }
    $("pass-form").reset();
    toast("密码已更新");
  });

  init();
})();
