# SBUI

基于 `sing-box` `-C /etc/sing-box/conf` 多文件架构的定制一键安装脚本与 **Go 单文件嵌入式 Web 管理面板**（v1）。

- **单内核架构**：专注 `sing-box`，后端预留 `CoreAdapter` 接口便于后续扩展其他内核。
- **零依赖 Web 面板**：Go 编译为单一静态二进制，前端 HTML/CSS/JS 通过 `embed.FS` 内嵌，无需 Node/Python/数据库。
- **CLI 与 Web 互通**：两端共同读写 `/etc/sing-box/conf/*.json`（一节点一文件），任何一端变更立即可见。
- **品牌去耦合**：不依赖推广外链，仓库地址可通过 `SBUI_REPO`、`SINGBOX_REPO`、`CADDY_REPO` 环境变量覆盖。

## 快速安装

### VPS 一键安装（推荐）

```bash
# wget 版
bash <(wget -qO- https://raw.githubusercontent.com/TikTok365/sbui/main/install.sh)

# curl 版
bash <(curl -fsSL https://raw.githubusercontent.com/TikTok365/sbui/main/install.sh)
```

> 说明：首次推送到 GitHub 后，请打一个版本标签（例如 `git tag v1.0.0 && git push origin v1.0.0`），GitHub Actions 会自动编译 `sb-panel-linux-amd64`、`sb-panel-linux-arm64` 和 `code.tar.gz` 并发布到 Release，VPS 即可零编译一键拉取安装。

### 自定义安装参数

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/TikTok365/sbui/main/install.sh) \
  --panel-bind 0.0.0.0 \
  --panel-port 18443 \
  --panel-path /my-secret/ \
  --panel-user admin \
  --panel-pass 'StrongPassword'
```

### 本地仓库安装（先构建 `sb-panel`）

```bash
bash build.sh
sudo bash install.sh -l -P dist/sb-panel-linux-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')
```

支持平台：Debian / Ubuntu / CentOS / RHEL / SUSE / Alpine（systemd / OpenRC，amd64 / arm64）。

## CLI 常用命令

```bash
sb help                        # 查看完整帮助
sb list                        # 列出全部节点
sb add [protocol]              # 添加节点 (VLESS-REALITY/Hysteria2/TUIC/AnyTLS/SS2022/WS/HU/H2-TLS)
sb change <name> <opt> <val>   # 修改节点参数 (port/uuid/passwd/sni/path/host)
sb info <name>                 # 查看节点 JSON 与分享链接
sb url <name>                  # 输出节点分享链接
sb qr <name>                   # 终端二维码
sb del <name>                  # 删除节点
sb test                        # 校验 sing-box 配置
sb dns [11|88|gg|cf|set|none]  # DNS 设置 (兼容 sing-box 1.12+ 格式)
sb log [level|del|none]        # 日志管理
sb bbr                         # 启用 BBR
sb update [core|sh|caddy|panel]
```

### Web 面板 CLI 管理

```bash
sb panel info
sb panel status | start | stop | restart
sb panel port <new_port>
sb panel path <new_path>
sb panel bind <127.0.0.1|0.0.0.0>
sb panel reset-pass [new_pass] [new_user]
```

## Web 面板功能

- **系统概览**：sing-box / Caddy 运行状态、内存/CPU/运行时间、公网 IP、一键校验与重启。
- **节点管理**：增删改查主流协议节点、自动生成 UUID / X25519 Reality 密钥对 / ShortID、分享链接弹窗与复制。
- **订阅中心**：Base64 URI 列表、sing-box 客户端 JSON、Clash Meta / mihomo YAML 预览、复制与下载。
- **实时日志**：基于 SSE（Server-Sent Events）的日志文件实时流。
- **主题与响应式**：原生 CSS 自适应亮色/暗色主题与移动端布局。

## 安全说明

- 默认监听 `127.0.0.1`（安装时可交互或通过 `--panel-bind 0.0.0.0` 切换）并启用随机端口与随机路径前缀。
- 管理员密码使用 `bcrypt` 哈希存储在 `/etc/sing-box/panel/config.json`（权限 `0600`）。
- 会话使用 HMAC-SHA256 签名并设置 `HttpOnly`、`SameSite=Lax` Cookie。
- 登录接口内置按 IP 计数防爆破限流（10 分钟内失败 5 次锁定 5 分钟）。
- 节点保存先写入临时目录并调用 `sing-box check -c ... -C ...`，校验通过后原子替换，失败不会破坏现有配置。
