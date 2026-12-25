#!/bin/bash

# CLI management for the Go web panel (sb-panel)
# Usage: sb panel [status|start|stop|restart|info|port|path|bind|reset-pass|init]

_panel_ensure_bin() {
    if [[ ! -x $is_panel_bin ]]; then
        err "未检测到面板二进制: ${is_panel_bin}\n请先运行安装脚本或执行: sb update panel"
    fi
}

_panel_svc() {
    local action="$1"
    if [[ -n $is_systemd ]]; then
        systemctl "$action" "$is_panel_name"
    elif [[ -n $is_openrc ]]; then
        rc-service "$is_panel_name" "$action"
    else
        err "未检测到 systemd 或 OpenRC."
    fi
}

_panel_update_json() {
    local filter="$1"
    shift
    [[ ! -f $is_panel_conf ]] && err "未找到面板配置文件: ${is_panel_conf}"
    local tmp
    tmp=$(mktemp)
    jq "$@" "$filter" "$is_panel_conf" >"$tmp" && mv -f "$tmp" "$is_panel_conf"
    chmod 600 "$is_panel_conf"
}

panel_info() {
    [[ ! -f $is_panel_conf ]] && err "未找到面板配置文件: ${is_panel_conf}"
    local bind port path user status_str
    bind=$(jq -r '.bind // "127.0.0.1"' "$is_panel_conf")
    port=$(jq -r '.port // 8443' "$is_panel_conf")
    path=$(jq -r '.base_path // "/"' "$is_panel_conf")
    user=$(jq -r '.username // "admin"' "$is_panel_conf")
    if pgrep -f "$is_panel_bin" >/dev/null 2>&1; then
        status_str=$(_green "running")
    else
        status_str=$(_red_bg "stopped")
    fi

    local host_display="$bind"
    if [[ $bind == "0.0.0.0" || $bind == "::" ]]; then
        local pub_ip
        pub_ip=$(_wget -4 -qO- --timeout=4 https://one.one.one.one/cdn-cgi/trace 2>/dev/null | awk -F= '/^ip=/{print $2}' || true)
        [[ -n $pub_ip ]] && host_display="$pub_ip"
    fi

    msg
    msg "========== ${is_brand} Web 面板信息 =========="
    msg "  状态:   ${status_str}"
    msg "  监听:   ${bind}:${port}"
    msg "  路径:   ${path}"
    msg "  用户名: ${user}"
    msg "  地址:   http://${host_display}:${port}${path}"
    msg "  配置:   ${is_panel_conf}"
    msg "========================================"
    msg
}

panel_init() {
    _panel_ensure_bin
    mkdir -p "$is_panel_dir"
    local bind="${1:-127.0.0.1}"
    local port="${2:-}"
    local path="${3:-}"
    local user="${4:-admin}"
    local pass="${5:-}"

    local cmd_args=("-config" "$is_panel_conf" "-init" "-bind" "$bind" "-user" "$user")
    [[ -n $port ]] && cmd_args+=("-port" "$port")
    [[ -n $path ]] && cmd_args+=("-path" "$path")
    [[ -n $pass ]] && cmd_args+=("-pass" "$pass")

    "$is_panel_bin" "${cmd_args[@]}"
    chmod 600 "$is_panel_conf"

    load systemd.sh
    install_service "$is_panel_name" &>/dev/null || true
    panel_info
}

panel_cmd() {
    local sub="${1:-info}"
    shift || true
    case $sub in
    status)
        if [[ -n $is_systemd ]]; then
            systemctl status "$is_panel_name" --no-pager
        elif [[ -n $is_openrc ]]; then
            rc-service "$is_panel_name" status
        else
            panel_info
        fi
        ;;
    start)
        _panel_ensure_bin
        _panel_svc start
        msg "$(_green "已启动 ${is_panel_name}")"
        ;;
    stop)
        _panel_svc stop
        msg "$(_yellow "已停止 ${is_panel_name}")"
        ;;
    restart)
        _panel_ensure_bin
        _panel_svc restart
        msg "$(_green "已重启 ${is_panel_name}")"
        ;;
    info)
        panel_info
        ;;
    port)
        local new_port="${1:-}"
        if [[ -z $new_port ]]; then
            read -rp "请输入新端口 (1-65535): " new_port
        fi
        if [[ ! $new_port =~ ^[0-9]+$ ]] || ((new_port < 1 || new_port > 65535)); then
            err "无效端口: $new_port"
        fi
        _panel_update_json '.port = $p' --argjson p "$new_port"
        _panel_svc restart &>/dev/null || true
        msg "$(_green "面板端口已更新为: ${new_port}")"
        panel_info
        ;;
    path)
        local new_path="${1:-}"
        if [[ -z $new_path ]]; then
            read -rp "请输入新安全路径前缀 (例如 /abc123): " new_path
        fi
        [[ $new_path != /* ]] && new_path="/${new_path}"
        [[ $new_path != */ ]] && new_path="${new_path}/"
        _panel_update_json '.base_path = $p' --arg p "$new_path"
        _panel_svc restart &>/dev/null || true
        msg "$(_green "面板路径已更新为: ${new_path}")"
        panel_info
        ;;
    bind)
        local new_bind="${1:-}"
        if [[ -z $new_bind ]]; then
            read -rp "请输入监听地址 (127.0.0.1 或 0.0.0.0): " new_bind
        fi
        if [[ $new_bind != "127.0.0.1" && $new_bind != "0.0.0.0" && $new_bind != "::1" && $new_bind != "::" ]]; then
            err "建议绑定 127.0.0.1 或 0.0.0.0, 收到: $new_bind"
        fi
        _panel_update_json '.bind = $b' --arg b "$new_bind"
        _panel_svc restart &>/dev/null || true
        msg "$(_green "面板监听地址已更新为: ${new_bind}")"
        panel_info
        ;;
    reset-pass)
        _panel_ensure_bin
        local new_pass="${1:-}"
        local new_user="${2:-}"
        local cmd_args=("-config" "$is_panel_conf" "-reset-pass")
        [[ -n $new_pass ]] && cmd_args+=("-pass" "$new_pass")
        [[ -n $new_user ]] && cmd_args+=("-user" "$new_user")
        "$is_panel_bin" "${cmd_args[@]}"
        _panel_svc restart &>/dev/null || true
        msg "$(_green "面板密码已重置并重启服务.")"
        ;;
    init)
        panel_init "$@"
        ;;
    *)
        err "未知 panel 子命令: ${sub}\n可用: status | start | stop | restart | info | port | path | bind | reset-pass | init"
        ;;
    esac
}
