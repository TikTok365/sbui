#!/bin/bash
set -euo pipefail

# SBUI One-Click Installer (sing-box + Go single-binary Web Panel)
# Supports: Debian / Ubuntu / CentOS / RHEL / SUSE / Alpine | systemd / OpenRC | amd64 / arm64
# Customize repos via env: SBUI_REPO, SINGBOX_REPO, CADDY_REPO

is_brand="SBUI"
is_core="sing-box"
is_core_name="sing-box"
is_core_repo="${SINGBOX_REPO:-SagerNet/sing-box}"
is_sh_repo="${SBUI_REPO:-TikTok365/sbui}"
is_core_dir="/etc/${is_core}"
is_core_bin="${is_core_dir}/bin/${is_core}"
is_conf_dir="${is_core_dir}/conf"
is_log_dir="/var/log/${is_core}"
is_config_json="${is_core_dir}/config.json"
is_sh_dir="${is_core_dir}/sh"
is_sh_bin="/usr/local/bin/${is_core}"
is_sb_bin="/usr/local/bin/sb"
is_panel_name="sb-panel"
is_panel_bin="${is_core_dir}/bin/${is_panel_name}"
is_panel_dir="${is_core_dir}/panel"
is_panel_conf="${is_panel_dir}/config.json"
is_pkg="wget tar bash jq"

red='\e[31m'
yellow='\e[33m'
green='\e[92m'
none='\e[0m'

err() { echo -e "\n${red}[错误]${none} $*\n" >&2; exit 1; }
msg() {
    local lvl="$1" text="$2" color="$none"
    case $lvl in
    warn) color="$yellow" ;;
    err)  color="$red" ;;
    ok)   color="$green" ;;
    esac
    echo -e "${color}$(date +'%T')${none}) ${text}"
}

show_help() {
    cat <<EOF
Usage: $0 [options]
  -f, --core-file <path>      自定义 sing-box 压缩包路径 (.tar.gz)
  -P, --panel-file <path>     自定义 sb-panel 二进制文件路径
  -l, --local-install         使用当前目录作为脚本源码目录
  -p, --proxy <addr>          使用代理下载 (如 http://127.0.0.1:7890)
  -v, --core-version <ver>    指定 sing-box 版本 (如 v1.12.0)
      --panel-bind <ip>       面板监听地址 (默认: 127.0.0.1, 可选 0.0.0.0)
      --panel-port <port>     面板监听端口 (默认: 随机)
      --panel-path <path>     面板安全路径前缀 (默认: 随机)
      --panel-user <user>     面板管理员用户名 (默认: admin)
      --panel-pass <pass>     面板管理员密码 (默认: 随机生成并回显)
      --no-panel              仅安装 CLI 与 sing-box，不安装 Web 面板
      --no-auto-node          安装完成后不自动创建示例节点
  -h, --help                  显示帮助
EOF
    exit 0
}

# Pre-flight checks
[[ ${EUID:-$(id -u)} -ne 0 ]] && err "请使用 root 用户运行此脚本."

cmd=$(type -P apt-get || type -P dnf || type -P yum || type -P zypper || type -P apk || true)
[[ -z $cmd ]] && err "仅支持 Ubuntu / Debian / CentOS / RHEL / SUSE / Alpine."
[[ $cmd == *apk ]] && is_pkg="${is_pkg} gcompat"

is_systemd=$(type -P systemctl || true)
is_openrc=$(type -P rc-service || true)
[[ -z $is_systemd && -z $is_openrc ]] && err "未检测到 systemd 或 OpenRC."

case $(uname -m) in
amd64 | x86_64) is_arch="amd64" ;;
*aarch64* | *armv8*) is_arch="arm64" ;;
*) err "仅支持 64 位架构 (amd64 / arm64)." ;;
esac

# Options
local_install=""
is_core_file=""
is_panel_file=""
is_core_ver=""
proxy=""
panel_bind="127.0.0.1"
panel_port=""
panel_path=""
panel_user="admin"
panel_pass=""
install_panel=1
auto_node=1

while [[ $# -gt 0 ]]; do
    case $1 in
    -f | --core-file)
        [[ -z ${2:-} || ! -f $2 ]] && err "无效的 core 文件: ${2:-}"
        is_core_file="$2"; shift 2 ;;
    -P | --panel-file)
        [[ -z ${2:-} || ! -f $2 ]] && err "无效的 panel 二进制文件: ${2:-}"
        is_panel_file="$2"; shift 2 ;;
    -l | --local-install)
        [[ ! -f "${PWD}/sb.sh" || ! -f "${PWD}/src/init.sh" ]] && err "当前目录不是完整的 SBUI 仓库目录."
        local_install=1; shift ;;
    -p | --proxy)
        [[ -z ${2:-} ]] && err "缺少代理地址."
        proxy="$2"; shift 2 ;;
    -v | --core-version)
        [[ -z ${2:-} ]] && err "缺少 sing-box 版本号."
        is_core_ver="v${2#v}"; shift 2 ;;
    --panel-bind)
        [[ -z ${2:-} ]] && err "缺少面板监听地址."
        panel_bind="$2"; shift 2 ;;
    --panel-port)
        [[ -z ${2:-} ]] && err "缺少面板监听端口."
        panel_port="$2"; shift 2 ;;
    --panel-path)
        [[ -z ${2:-} ]] && err "缺少面板安全路径."
        panel_path="$2"; shift 2 ;;
    --panel-user)
        [[ -z ${2:-} ]] && err "缺少面板管理员用户名."
        panel_user="$2"; shift 2 ;;
    --panel-pass)
        [[ -z ${2:-} ]] && err "缺少面板管理员密码."
        panel_pass="$2"; shift 2 ;;
    --no-panel) install_panel=0; shift ;;
    --no-auto-node) auto_node=0; shift ;;
    -h | --help) show_help ;;
    *) err "未知参数: $1" ;;
    esac
done

_wget() {
    if [[ -n $proxy ]]; then
        https_proxy="$proxy" http_proxy="$proxy" wget --no-check-certificate "$@"
    else
        wget --no-check-certificate "$@"
    fi
}

install_deps() {
    msg warn "安装依赖包: ${is_pkg}"
    if [[ $cmd == *apk ]]; then
        apk update &>/dev/null
        apk add --no-cache $is_pkg &>/dev/null
    elif [[ $cmd == *zypper ]]; then
        $cmd --non-interactive refresh &>/dev/null || true
        $cmd --non-interactive install $is_pkg &>/dev/null
    else
        $cmd update -y &>/dev/null || true
        $cmd install -y $is_pkg &>/dev/null
    fi
}

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

msg ok "开始安装 ${is_brand} (架构: ${is_arch})"
install_deps

# 1. Install SBUI scripts
mkdir -p "$is_sh_dir"
if [[ -n $local_install ]]; then
    msg warn "从本地目录安装脚本: ${PWD}"
    cp -rf "${PWD}/sb.sh" "${PWD}/install.sh" "${PWD}/src" "$is_sh_dir/"
else
    msg warn "下载 ${is_brand} 脚本..."
    if ! _wget -t 3 -qO "${tmpdir}/sh.tar.gz" "https://github.com/${is_sh_repo}/releases/latest/download/code.tar.gz"; then
        msg warn "未检测到 Release 脚本包，改为从 main 分支拉取源码..."
        _wget -t 3 -qO "${tmpdir}/sh.tar.gz" "https://codeload.github.com/${is_sh_repo}/tar.gz/refs/heads/main" \
            || err "下载 ${is_brand} 脚本失败."
        tar zxf "${tmpdir}/sh.tar.gz" --strip-components 1 -C "$is_sh_dir"
    else
        tar zxf "${tmpdir}/sh.tar.gz" -C "$is_sh_dir"
    fi
fi
chmod +x "${is_sh_dir}/sb.sh"
ln -sf "${is_sh_dir}/sb.sh" "$is_sh_bin"
ln -sf "${is_sh_dir}/sb.sh" "$is_sb_bin"

# 2. Install sing-box core
mkdir -p "${is_core_dir}/bin" "$is_conf_dir" "$is_log_dir"
if [[ -n $is_core_file ]]; then
    msg warn "使用本地 sing-box 压缩包: ${is_core_file}"
    tar zxf "$is_core_file" --strip-components 1 -C "${is_core_dir}/bin"
else
    if [[ -z $is_core_ver ]]; then
        is_core_ver=$(_wget -qO- "https://api.github.com/repos/${is_core_repo}/releases/latest?v=$RANDOM" \
            | grep tag_name | grep -E -o 'v([0-9.]+)' | head -n1 || true)
    fi
    [[ -z $is_core_ver ]] && err "获取 sing-box 最新版本失败."
    core_url="https://github.com/${is_core_repo}/releases/download/${is_core_ver}/${is_core}-${is_core_ver#v}-linux-${is_arch}.tar.gz"
    msg warn "下载 sing-box ${is_core_ver}: ${core_url}"
    _wget -t 3 -qO "${tmpdir}/core.tar.gz" "$core_url" || err "下载 sing-box 失败."
    tar zxf "${tmpdir}/core.tar.gz" --strip-components 1 -C "${is_core_dir}/bin"
fi
chmod +x "$is_core_bin"

# 3. Install base config & sing-box service
SBUI_NO_MAIN=1 . "${is_sh_dir}/src/init.sh"
load core.sh
load systemd.sh
ensure_base_config
install_service "$is_core" &>/dev/null || true

# 4. Optional auto node
if ((auto_node == 1)); then
    msg ok "创建默认 Hysteria2 节点..."
    add_node hy2 || msg warn "默认节点创建失败，可稍后运行 sb add 手动添加."
else
    manage restart &>/dev/null || true
fi

# 5. Install & initialize Go Web Panel
if ((install_panel == 1)); then
    if [[ -n $is_panel_file ]]; then
        msg warn "使用本地面板二进制: ${is_panel_file}"
        cp -f "$is_panel_file" "$is_panel_bin"
    else
        panel_url="https://github.com/${is_sh_repo}/releases/latest/download/${is_panel_name}-linux-${is_arch}"
        msg warn "下载 Web 面板: ${panel_url}"
        _wget -t 3 -qO "$is_panel_bin" "$panel_url" || err "下载 sb-panel 失败 (可用 -P 指定本地构建的二进制或 --no-panel 跳过)."
    fi
    chmod +x "$is_panel_bin"

    # Interactive bind choice if attached to TTY and default wasn't overridden
    if [[ -t 0 && $panel_bind == "127.0.0.1" ]]; then
        read -rp "Web 面板监听地址? [1] 127.0.0.1 (仅本机/反代推荐)  [2] 0.0.0.0 (公网直连) [默认 1]: " bind_choice
        [[ ${bind_choice:-1} == "2" ]] && panel_bind="0.0.0.0"
    fi

    load panel.sh
    panel_init "$panel_bind" "$panel_port" "$panel_path" "$panel_user" "$panel_pass"
    manage start panel &>/dev/null || true
fi

msg ok "${is_brand} 安装完成!"
msg "常用命令: sb help | sb list | sb add | sb panel info"
