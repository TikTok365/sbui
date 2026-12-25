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
      .map((p) => `<option value="${p.id}">${p.label} (${p.group})</option>`)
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

  async function loadNodes() {
    const res = await api("api/nodes");
    if (res.status === 401) return showLogin();
    if (!res.ok) return;
    const d = await res.json();
    state.nodes = d.nodes || [];
    const tbody = $("nodes-tbody");
    if (state.nodes.length === 0) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:24px;">暂无节点，点击右上角「+ 添加节点」创建</td></tr>`;
      return;
    }
    tbody.innerHTML = state.nodes
      .map((n) => {
        const enabled = n.enabled !== false;
        const pill = n.disabled_by_quota
          ? `<span class="status-pill pill-quota">超额停用</span>`
          : enabled
          ? `<span class="status-pill pill-on">启用中</span>`
          : `<span class="status-pill pill-off">已停用</span>`;
        const used = (Number(n.upload) || 0) + (Number(n.download) || 0);
        const quota = Number(n.quota_bytes) || 0;
        let progHtml = "";
        if (quota > 0) {
          const pct = Math.min(100, Math.round((used / quota) * 100));
          const cls = used >= quota ? "prog-danger" : pct >= 80 ? "prog-warn" : "prog-ok";
          progHtml = `<div class="progress-track"><div class="progress-fill ${cls}" style="width:${pct}%"></div></div>`;
        }
        const expireText = n.expire_at
          ? ` · 到期 ${new Date(n.expire_at * 1000).toLocaleDateString()}`
          : "";
        return `
      <tr>
        <td><strong>${escapeHtml(n.tag)}</strong><div class="muted">${escapeHtml(n.id)}</div></td>
        <td>${escapeHtml(n.protocol)}</td>
        <td>${pill}</td>
        <td>${n.port}</td>
        <td class="traffic-cell">
          <div class="traffic-meta">↑${formatBytes(n.upload)} ↓${formatBytes(n.download)}${quota > 0 ? ` / ${formatBytes(quota)}` : ""}${escapeHtml(expireText)}</div>
          ${progHtml}
        </td>
        <td>${escapeHtml(n.host || n.sni || "-")}</td>
        <td>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="share" data-id="${escapeAttr(n.id)}">二维码</button>
            <button class="btn btn-ghost btn-sm" data-action="quota" data-id="${escapeAttr(n.id)}">配额</button>
            <button class="btn btn-ghost btn-sm" data-action="reset" data-id="${escapeAttr(n.id)}">重置</button>
            <button class="btn btn-ghost btn-sm" data-action="toggle" data-id="${escapeAttr(n.id)}">${enabled ? "停用" : "启用"}</button>
            <button class="btn btn-ghost btn-sm" data-action="edit" data-id="${escapeAttr(n.id)}">编辑</button>
            <button class="btn btn-danger btn-sm" data-action="del" data-id="${escapeAttr(n.id)}">删除</button>
          </div>
        </td>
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

  function openNodeModal(node = null) {
    $("modal-title").textContent = node ? "编辑节点" : "添加节点";
    $("node-id").value = node?.id || "";
    $("node-protocol").value = node?.protocol || (state.protocols[0]?.id || "vless-reality");
    $("node-port").value = node?.port || Math.floor(15000 + Math.random() * 40000);
    $("node-tag").value = node?.tag || "";
    $("node-sni").value = node?.sni || "";
    $("node-host").value = node?.host || "";
    $("node-path").value = node?.path || "";
    $("node-uuid").value = node?.uuid || "";
    $("node-password").value = node?.password || "";
    $("node-method").value = node?.method || "";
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
    const payload = {
      protocol: $("node-protocol").value,
      port: Number($("node-port").value),
      tag: $("node-tag").value.trim(),
      sni: $("node-sni").value.trim(),
      host: $("node-host").value.trim(),
      path: $("node-path").value.trim(),
      uuid: $("node-uuid").value.trim(),
      password: $("node-password").value.trim(),
      method: $("node-method").value,
    };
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
    } else if (btn.dataset.action === "toggle") {
      const target = node.enabled === false;
      const res = await api(`api/nodes/${encodeURIComponent(id)}/toggle`, {
        method: "POST",
        body: JSON.stringify({ enabled: target }),
      });
      if (res.ok) {
        toast(target ? "节点已启用" : "节点已停用");
        await Promise.all([loadNodes(), loadStatus()]);
      } else {
        toast("切换状态失败");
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
