(() => {
  const $ = (id) => document.getElementById(id);
  let state = {
    protocols: [],
    nodes: [],
    currentSub: "uri",
    logSource: null,
    logPaused: false,
  };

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

    $("stats-grid").innerHTML = `
      <div class="stat-card">
        <div class="stat-label">sing-box 状态</div>
        <div class="stat-value ${coreRunning ? "badge-ok" : "badge-bad"}">${coreRunning ? "运行中" : "已停止"}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">节点数量</div>
        <div class="stat-value">${d.node_count}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">内存占用</div>
        <div class="stat-value" style="font-size:1.05rem">${memText}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">公网 IP</div>
        <div class="stat-value" style="font-size:1.05rem">${d.sys?.public_ip || "-"}</div>
      </div>
    `;
    $("core-info").innerHTML = `
      <div class="kv-item"><span>内核版本</span>${d.core?.version || "-"}</div>
      <div class="kv-item"><span>系统平台</span>${d.sys?.os}/${d.sys?.arch} (${d.sys?.num_cpu} vCPU)</div>
      <div class="kv-item"><span>运行时长</span>${formatUptime(d.sys?.uptime_sec)}</div>
      <div class="kv-item"><span>Caddy</span>${d.sys?.caddy_running ? "运行中" : "未运行"}</div>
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
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:24px;">暂无节点，点击右上角「+ 添加节点」创建</td></tr>`;
      return;
    }
    tbody.innerHTML = state.nodes
      .map(
        (n) => `
      <tr>
        <td><strong>${escapeHtml(n.tag)}</strong><div class="muted">${escapeHtml(n.id)}</div></td>
        <td>${escapeHtml(n.protocol)}</td>
        <td>${escapeHtml(n.listen || "::")}</td>
        <td>${n.port}</td>
        <td>${escapeHtml(n.host || n.sni || "-")}</td>
        <td>
          <div class="row-actions">
            <button class="btn btn-ghost btn-sm" data-action="share" data-id="${escapeAttr(n.id)}">链接</button>
            <button class="btn btn-ghost btn-sm" data-action="edit" data-id="${escapeAttr(n.id)}">编辑</button>
            <button class="btn btn-danger btn-sm" data-action="del" data-id="${escapeAttr(n.id)}">删除</button>
          </div>
        </td>
      </tr>`
      )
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
  $("share-close").addEventListener("click", () => $("share-modal").classList.add("hidden"));
  $("share-copy").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("share-text").value);
    toast("分享链接已复制");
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
      $("share-text").value = node.share_url || "";
      $("share-modal").classList.remove("hidden");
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
