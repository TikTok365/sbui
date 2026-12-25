#!/bin/bash

# SBUI configuration and environment initialization
# Override SBUI_REPO / SINGBOX_REPO / CADDY_REPO via environment if needed.

is_brand="SBUI"
is_sh_ver="${is_sh_ver:-v1.0.0}"

# ANSI colors
red='\e[31m'
yellow='\e[33m'
gray='\e[90m'
green='\e[92m'
blue='\e[94m'
magenta='\e[95m'
cyan='\e[96m'
none='\e[0m'

_red() { echo -e "${red}$*${none}"; }
_blue() { echo -e "${blue}$*${none}"; }
_cyan() { echo -e "${cyan}$*${none}"; }
_green() { echo -e "${green}$*${none}"; }
_yellow() { echo -e "${yellow}$*${none}"; }
_magenta() { echo -e "${magenta}$*${none}"; }
_red_bg() { echo -e "\e[41m$*${none}"; }

_rm() { rm -rf "$@"; }
_cp() { cp -rf "$@"; }
_sed() { sed -i "$@"; }
_mkdir() { mkdir -p "$@"; }

is_err=$(_red_bg "错误!")
is_warn=$(_red_bg "警告!")

err() {
    echo -e "\n${is_err} $*\n"
    [[ ${is_dont_auto_exit:-} ]] && return 1
    exit 1
}

warn() {
    echo -e "\n${is_warn} $*\n"
}

msg() {
    echo -e "$@"
}

msg_ul() {
    echo -e "\e[4m$*\e[0m"
}

# Repositories (customizable via environment variables)
is_core=sing-box
is_core_name=sing-box
is_core_repo="${SINGBOX_REPO:-SagerNet/sing-box}"
is_sh_repo="${SBUI_REPO:-TikTok365/sbui}"
is_caddy_repo="${CADDY_REPO:-caddyserver/caddy}"

# Directories and files
is_core_dir="${SBUI_CORE_DIR:-/etc/${is_core}}"
is_core_bin="${is_core_dir}/bin/${is_core}"
is_conf_dir="${is_core_dir}/conf"
is_log_dir="${SBUI_LOG_DIR:-/var/log/${is_core}}"
is_config_json="${is_core_dir}/config.json"

is_sh_bin="/usr/local/bin/${is_core}"
is_sb_bin="/usr/local/bin/sb"
is_sh_dir="${SBUI_SH_DIR:-${is_core_dir}/sh}"

is_panel_name="sb-panel"
is_panel_dir="${is_core_dir}/panel"
is_panel_bin="${is_core_dir}/bin/${is_panel_name}"
is_panel_conf="${is_panel_dir}/config.json"

is_caddy_bin="/usr/local/bin/caddy"
is_caddy_dir="/etc/caddy"
is_caddyfile="${is_caddy_dir}/Caddyfile"
is_caddy_conf="${is_caddy_dir}/sbui"
is_http_port=80
is_https_port=443

is_pkg="wget unzip tar qrencode bash jq"

# Load helper module
load() {
    # shellcheck source=/dev/null
    . "${is_sh_dir}/src/$1"
}

# Download helper
_wget() {
    if [[ -n ${proxy:-} ]]; then
        https_proxy="$proxy" http_proxy="$proxy" wget -q --show-progress --no-check-certificate "$@"
    else
        wget --no-check-certificate "$@"
    fi
}

# Package manager detection
cmd=$(type -P apt-get || type -P yum || type -P dnf || type -P zypper || type -P apk || true)

# Architecture detection
case $(uname -m) in
amd64 | x86_64)
    is_arch="amd64"
    ;;
*aarch64* | *armv8*)
    is_arch="arm64"
    ;;
*)
    err "此脚本仅支持 64 位系统 (amd64 / arm64)..."
    ;;
esac

# Init system detection
is_systemd=$(type -P systemctl || true)
is_openrc=$(type -P rc-service || true)

# Service status detection
is_core_ver=""
if [[ -x $is_core_bin ]]; then
    is_core_ver=$($is_core_bin version 2>/dev/null | head -n1 | awk '{print $3}')
fi

is_core_stop=""
if pgrep -f "$is_core_bin" >/dev/null 2>&1; then
    is_core_status=$(_green "running")
else
    is_core_status=$(_red_bg "stopped")
    is_core_stop=1
fi

is_panel_stop=""
is_panel_ver=""
if [[ -x $is_panel_bin ]]; then
    is_panel_ver=$($is_panel_bin -version 2>/dev/null | head -n1 || true)
fi
if pgrep -f "$is_panel_bin" >/dev/null 2>&1; then
    is_panel_status=$(_green "running")
else
    is_panel_status=$(_red_bg "stopped")
    is_panel_stop=1
fi

is_caddy=""
is_caddy_service=""
if [[ -n $is_systemd ]]; then
    is_caddy_service=$(systemctl list-units --full -a 2>/dev/null | grep caddy.service || true)
elif [[ -n $is_openrc ]]; then
    [[ -f /etc/init.d/caddy ]] && is_caddy_service=1
fi

if [[ -f $is_caddy_bin && -d $is_caddy_dir && -n $is_caddy_service ]]; then
    is_caddy=1
    is_caddy_ver=$($is_caddy_bin version 2>/dev/null | head -n1 | awk '{print $1}')
    is_tmp_http_port=$(grep -E '^ {2,}http_port|^http_port' "$is_caddyfile" 2>/dev/null | grep -E -o '[0-9]+' | head -n1 || true)
    is_tmp_https_port=$(grep -E '^ {2,}https_port|^https_port' "$is_caddyfile" 2>/dev/null | grep -E -o '[0-9]+' | head -n1 || true)
    [[ -n $is_tmp_http_port ]] && is_http_port=$is_tmp_http_port
    [[ -n $is_tmp_https_port ]] && is_https_port=$is_tmp_https_port
    if pgrep -f "$is_caddy_bin" >/dev/null 2>&1; then
        is_caddy_status=$(_green "running")
    else
        is_caddy_status=$(_red_bg "stopped")
        is_caddy_stop=1
    fi
fi

# Run core dispatcher unless sourced with SBUI_NO_MAIN=1
if [[ -z ${SBUI_NO_MAIN:-} ]]; then
    load core.sh
    # shellcheck disable=SC2086
    main ${args:-main}
fi
