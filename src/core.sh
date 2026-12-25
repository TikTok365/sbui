#!/bin/bash

# SBUI core CLI node & service management.
# Shares /etc/sing-box/conf/*.json directly with sb-panel (one node = one JSON file).

protocol_list=(
    "VLESS-REALITY"
    "Hysteria2"
    "TUIC"
    "AnyTLS"
    "Shadowsocks"
    "VMess-WS-TLS"
    "VLESS-WS-TLS"
    "Trojan-WS-TLS"
    "VMess-HTTPUpgrade-TLS"
    "VLESS-HTTPUpgrade-TLS"
    "VMess-H2-TLS"
    "VLESS-H2-TLS"
    "Trojan-H2-TLS"
)

ss_method_list=(
    "2022-blake3-aes-128-gcm"
    "2022-blake3-aes-256-gcm"
    "2022-blake3-chacha20-poly1305"
    "aes-128-gcm"
    "aes-256-gcm"
    "chacha20-ietf-poly1305"
)

servername_list=(
    "www.cloudflare.com"
    "www.amazon.com"
    "www.microsoft.com"
    "www.apple.com"
    "www.bing.com"
)

# shuf fallback for BusyBox environments
if ! type -P shuf &>/dev/null; then
    shuf() {
        local min=0 max=100
        while [[ $# -gt 0 ]]; do
            case $1 in
            -i) IFS=- read -r min max <<<"$2"; shift 2 ;;
            -n) shift 2 ;;
            *) shift ;;
            esac
        done
        echo $((RANDOM % (max - min + 1) + min))
    }
fi

get_uuid() {
    if [[ -r /proc/sys/kernel/random/uuid ]]; then
        cat /proc/sys/kernel/random/uuid
    elif [[ -x $is_core_bin ]]; then
        "$is_core_bin" generate uuid
    else
        err "无法生成 UUID."
    fi
}

get_rand_hex() {
    local bytes="${1:-8}"
    if type -P openssl &>/dev/null; then
        openssl rand -hex "$bytes"
    else
        head -c "$bytes" /dev/urandom | od -An -tx1 | tr -d ' \n'
    fi
}

get_ip() {
    if [[ -n ${ip:-} ]]; then
        return
    fi
    local detected
    detected=$(_wget -4 -qO- --timeout=5 https://one.one.one.one/cdn-cgi/trace 2>/dev/null | awk -F= '/^ip=/{print $2}' || true)
    [[ -z $detected ]] && detected=$(_wget -6 -qO- --timeout=5 https://one.one.one.one/cdn-cgi/trace 2>/dev/null | awk -F= '/^ip=/{print $2}' || true)
    if [[ -n $detected ]]; then
        ip="$detected"
    else
        err "获取服务器公网 IP 失败."
    fi
}

is_port_used() {
    local p="$1"
    if type -P ss &>/dev/null; then
        ss -tuln 2>/dev/null | awk '{print $5}' | grep -qE "[:.]${p}$"
    elif type -P netstat &>/dev/null; then
        netstat -tuln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${p}$"
    else
        return 1
    fi
}

get_port() {
    local count=0 p
    while :; do
        ((count++))
        ((count > 200)) && err "自动获取可用端口失败次数超过 200 次."
        p=$(shuf -i 10000-60000 -n 1)
        if ! is_port_used "$p"; then
            echo "$p"
            return
        fi
    done
}

get_pbk() {
    local out
    out=$("$is_core_bin" generate reality-keypair)
    is_private_key=$(awk '/PrivateKey/ {print $2}' <<<"$out")
    is_public_key=$(awk '/PublicKey/ {print $2}' <<<"$out")
    [[ -z $is_private_key || -z $is_public_key ]] && err "生成 Reality 密钥对失败."
}

get_ss2022_pass() {
    local method="${1:-2022-blake3-aes-256-gcm}"
    local bytes=32
    [[ $method == *128* ]] && bytes=16
    if [[ -x $is_core_bin ]]; then
        "$is_core_bin" generate rand --base64 "$bytes"
    elif type -P openssl &>/dev/null; then
        openssl rand -base64 "$bytes"
    else
        head -c "$bytes" /dev/urandom | base64
    fi
}

ensure_base_config() {
    mkdir -p "$is_conf_dir" "$is_log_dir"
    if [[ ! -f $is_config_json ]]; then
        cat >"$is_config_json" <<EOF
{
  "log": {
    "output": "${is_log_dir}/access.log",
    "level": "info",
    "timestamp": true
  },
  "dns": {
    "servers": [
      {
        "tag": "local",
        "type": "local"
      }
    ]
  },
  "outbounds": [
    {
      "tag": "direct",
      "type": "direct"
    }
  ],
  "route": {
    "rules": []
  }
}
EOF
    fi
}

ensure_self_cert() {
    local cert_dir="${is_core_dir}/tls"
    local cert_path="${cert_dir}/self.crt"
    local key_path="${cert_dir}/self.key"
    mkdir -p "$cert_dir"
    if [[ ! -f $cert_path || ! -f $key_path ]]; then
        if type -P openssl &>/dev/null; then
            openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -keyout "$key_path" -out "$cert_path" -days 3650 \
                -subj "/CN=www.bing.com" &>/dev/null
        elif [[ -x $is_core_bin ]]; then
            local pair
            pair=$("$is_core_bin" generate tls-keypair www.bing.com --months 120)
            echo "$pair" | awk '/BEGIN PRIVATE KEY/,/END PRIVATE KEY/' >"$key_path"
            echo "$pair" | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' >"$cert_path"
        else
            err "无法生成自签名 TLS 证书 (需要 openssl 或 sing-box)."
        fi
        chmod 600 "$key_path"
    fi
    is_tls_cert="$cert_path"
    is_tls_key="$key_path"
}

check_config() {
    local check_dir="${1:-$is_conf_dir}"
    if [[ -x $is_core_bin ]]; then
        "$is_core_bin" check -c "$is_config_json" -C "$check_dir"
    else
        warn "未检测到 ${is_core_bin}, 跳过 sing-box check."
    fi
}

atomic_write_node() {
    local target_file="$1"
    local content="$2"
    local tmpdir
    tmpdir=$(mktemp -d)
    cp -f "${is_conf_dir}"/*.json "$tmpdir/" 2>/dev/null || true
    local base
    base=$(basename "$target_file")
    printf '%s\n' "$content" >"${tmpdir}/${base}"

    if ! check_config "$tmpdir"; then
        rm -rf "$tmpdir"
        err "配置校验失败, 已中止写入并保持原配置不变."
    fi

    mv -f "${tmpdir}/${base}" "$target_file"
    rm -rf "$tmpdir"
}

manage() {
    local action="$1"
    local target="${2:-$is_core}"
    if [[ $target == "panel" ]]; then
        load panel.sh
        panel_cmd "$action"
        return
    fi

    case $action in
    start | stop | restart | status)
        if [[ -n $is_systemd ]]; then
            systemctl "$action" "$target"
        elif [[ -n $is_openrc ]]; then
            rc-service "$target" "$action"
        else
            err "未检测到 systemd 或 OpenRC."
        fi
        ;;
    test)
        check_config "$is_conf_dir"
        msg "$(_green "配置校验通过!")"
        ;;
    *)
        err "未知管理动作: $action"
        ;;
    esac
}

list_nodes() {
    mkdir -p "$is_conf_dir"
    local found=0
    msg
    printf "%-32s %-18s %-8s %s\n" "名称" "类型" "端口" "监听"
    printf "%-32s %-18s %-8s %s\n" "--------------------------------" "------------------" "--------" "--------"
    for f in "${is_conf_dir}"/*.json; do
        [[ ! -f $f ]] && continue
        found=1
        local name type port listen
        name=$(basename "$f")
        type=$(jq -r '.inbounds[0].type // "unknown"' "$f")
        port=$(jq -r '.inbounds[0].listen_port // "-"' "$f")
        listen=$(jq -r '.inbounds[0].listen // "0.0.0.0"' "$f")
        printf "%-32s %-18s %-8s %s\n" "$name" "$type" "$port" "$listen"
    done
    if ((found == 0)); then
        msg "  (暂无节点配置, 使用 sb add 添加)"
    fi
    msg
}

resolve_node_file() {
    local name="$1"
    if [[ -f "${is_conf_dir}/${name}" ]]; then
        echo "${is_conf_dir}/${name}"
    elif [[ -f "${is_conf_dir}/${name}.json" ]]; then
        echo "${is_conf_dir}/${name}.json"
    else
        err "未找到节点: ${name}"
    fi
}

build_node_url() {
    local f="$1"
    get_ip
    local type port tag
    type=$(jq -r '.inbounds[0].type' "$f")
    port=$(jq -r '.inbounds[0].listen_port' "$f")
    tag=$(jq -r '.inbounds[0].tag // "node"' "$f")
    case $type in
    vless)
        local uuid reality sni pbk sid flow net path host
        uuid=$(jq -r '.inbounds[0].users[0].uuid' "$f")
        reality=$(jq -r '.inbounds[0].tls.reality.enabled // false' "$f")
        sni=$(jq -r '.inbounds[0].tls.server_name // ""' "$f")
        flow=$(jq -r '.inbounds[0].users[0].flow // ""' "$f")
        net=$(jq -r '.inbounds[0].transport.type // "tcp"' "$f")
        path=$(jq -r '.inbounds[0].transport.path // ""' "$f")
        host=$(jq -r '.inbounds[0].transport.headers.Host // .inbounds[0].tls.server_name // ""' "$f")
        if [[ $reality == "true" ]]; then
            sid=$(jq -r '.inbounds[0].tls.reality.short_id[0] // ""' "$f")
            echo "vless://${uuid}@${ip}:${port}?encryption=none&flow=${flow}&security=reality&sni=${sni}&fp=chrome&sid=${sid}&type=tcp#${tag}"
        else
            echo "vless://${uuid}@${host:-$ip}:${port}?encryption=none&security=tls&sni=${sni}&type=${net}&host=${host}&path=${path}#${tag}"
        fi
        ;;
    hysteria2)
        local pass sni
        pass=$(jq -r '.inbounds[0].users[0].password' "$f")
        sni=$(jq -r '.inbounds[0].tls.server_name // "www.bing.com"' "$f")
        echo "hysteria2://${pass}@${ip}:${port}?insecure=1&sni=${sni}#${tag}"
        ;;
    tuic)
        local uuid pass sni
        uuid=$(jq -r '.inbounds[0].users[0].uuid' "$f")
        pass=$(jq -r '.inbounds[0].users[0].password' "$f")
        sni=$(jq -r '.inbounds[0].tls.server_name // "www.bing.com"' "$f")
        echo "tuic://${uuid}:${pass}@${ip}:${port}?congestion_control=bbr&alpn=h3&sni=${sni}&allow_insecure=1#${tag}"
        ;;
    shadowsocks)
        local method pass encoded
        method=$(jq -r '.inbounds[0].method' "$f")
        pass=$(jq -r '.inbounds[0].password' "$f")
        encoded=$(printf '%s:%s' "$method" "$pass" | base64 -w0 2>/dev/null || printf '%s:%s' "$method" "$pass" | base64 | tr -d '\n')
        echo "ss://${encoded}@${ip}:${port}#${tag}"
        ;;
    anytls)
        local pass sni
        pass=$(jq -r '.inbounds[0].users[0].password' "$f")
        sni=$(jq -r '.inbounds[0].tls.server_name // "www.bing.com"' "$f")
        echo "anytls://${pass}@${ip}:${port}?sni=${sni}&insecure=1#${tag}"
        ;;
    trojan)
        local pass sni net path
        pass=$(jq -r '.inbounds[0].users[0].password' "$f")
        sni=$(jq -r '.inbounds[0].tls.server_name // ""' "$f")
        net=$(jq -r '.inbounds[0].transport.type // "tcp"' "$f")
        path=$(jq -r '.inbounds[0].transport.path // ""' "$f")
        echo "trojan://${pass}@${sni:-$ip}:${port}?security=tls&sni=${sni}&type=${net}&path=${path}#${tag}"
        ;;
    *)
        echo "(协议 ${type} 请在 Web 面板查看完整分享链接与订阅)"
        ;;
    esac
}

node_info() {
    local f
    f=$(resolve_node_file "$1")
    msg
    msg "文件: ${f}"
    jq '.' "$f"
    msg "链接: $(build_node_url "$f")"
    msg
}

node_qr() {
    local url
    url=$(build_node_url "$(resolve_node_file "$1")")
    if type -P qrencode &>/dev/null; then
        qrencode -t ANSIUTF8 "$url"
    else
        msg "未安装 qrencode, 分享链接如下:"
        msg "$url"
    fi
}

add_node() {
    ensure_base_config
    local proto="${1:-}"
    shift || true

    if [[ -z $proto ]]; then
        msg "\n请选择要添加的协议:"
        local idx=1
        for p in "${protocol_list[@]}"; do
            msg "  ${idx}) ${p}"
            ((idx++))
        done
        local choice
        read -rp "请输入序号 [1-${#protocol_list[@]}]: " choice
        if [[ ! $choice =~ ^[0-9]+$ ]] || ((choice < 1 || choice > ${#protocol_list[@]})); then
            err "无效选择."
        fi
        proto="${protocol_list[$((choice - 1))]}"
    fi

    local p_lower="${proto,,}"
    local port uuid pass sni short_id node_json filename tag host path method

    case $p_lower in
    reality | vless-reality)
        port="${1:-$(get_port)}"
        uuid=$(get_uuid)
        sni="${2:-${servername_list[0]}}"
        short_id=$(get_rand_hex 8)
        get_pbk
        tag="vless-reality-${port}"
        filename="${tag}.json"
        node_json=$(cat <<EOF
{
  "inbounds": [
    {
      "type": "vless",
      "tag": "${tag}",
      "listen": "0.0.0.0",
      "listen_port": ${port},
      "users": [
        {
          "uuid": "${uuid}",
          "flow": "xtls-rprx-vision"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${sni}",
        "reality": {
          "enabled": true,
          "handshake": {
            "server": "${sni}",
            "server_port": 443
          },
          "private_key": "${is_private_key}",
          "short_id": ["${short_id}"]
        }
      }
    }
  ]
}
EOF
)
        atomic_write_node "${is_conf_dir}/${filename}" "$node_json"
        manage restart &>/dev/null || true
        msg "$(_green "已添加 VLESS-REALITY 节点: ${filename}")"
        msg "  端口: ${port}"
        msg "  UUID: ${uuid}"
        msg "  SNI:  ${sni}"
        msg "  PublicKey: ${is_public_key}"
        msg "  ShortID:   ${short_id}"
        ;;
    hy2 | hysteria2)
        port="${1:-$(get_port)}"
        pass="${2:-$(get_uuid)}"
        sni="${3:-www.bing.com}"
        ensure_self_cert
        tag="hysteria2-${port}"
        filename="${tag}.json"
        node_json=$(cat <<EOF
{
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "${tag}",
      "listen": "0.0.0.0",
      "listen_port": ${port},
      "users": [
        {
          "password": "${pass}"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${sni}",
        "certificate_path": "${is_tls_cert}",
        "key_path": "${is_tls_key}"
      }
    }
  ]
}
EOF
)
        atomic_write_node "${is_conf_dir}/${filename}" "$node_json"
        manage restart &>/dev/null || true
        msg "$(_green "已添加 Hysteria2 节点: ${filename}")"
        msg "  端口: ${port}"
        msg "  密码: ${pass}"
        ;;
    tuic)
        port="${1:-$(get_port)}"
        uuid=$(get_uuid)
        pass="${2:-$(get_rand_hex 12)}"
        sni="${3:-www.bing.com}"
        ensure_self_cert
        tag="tuic-${port}"
        filename="${tag}.json"
        node_json=$(cat <<EOF
{
  "inbounds": [
    {
      "type": "tuic",
      "tag": "${tag}",
      "listen": "0.0.0.0",
      "listen_port": ${port},
      "users": [
        {
          "uuid": "${uuid}",
          "password": "${pass}"
        }
      ],
      "congestion_control": "bbr",
      "tls": {
        "enabled": true,
        "server_name": "${sni}",
        "alpn": ["h3"],
        "certificate_path": "${is_tls_cert}",
        "key_path": "${is_tls_key}"
      }
    }
  ]
}
EOF
)
        atomic_write_node "${is_conf_dir}/${filename}" "$node_json"
        manage restart &>/dev/null || true
        msg "$(_green "已添加 TUIC 节点: ${filename}")"
        ;;
    anytls)
        port="${1:-$(get_port)}"
        pass="${2:-$(get_uuid)}"
        sni="${3:-www.bing.com}"
        ensure_self_cert
        tag="anytls-${port}"
        filename="${tag}.json"
        node_json=$(cat <<EOF
{
  "inbounds": [
    {
      "type": "anytls",
      "tag": "${tag}",
      "listen": "0.0.0.0",
      "listen_port": ${port},
      "users": [
        {
          "password": "${pass}"
        }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${sni}",
        "certificate_path": "${is_tls_cert}",
        "key_path": "${is_tls_key}"
      }
    }
  ]
}
EOF
)
        atomic_write_node "${is_conf_dir}/${filename}" "$node_json"
        manage restart &>/dev/null || true
        msg "$(_green "已添加 AnyTLS 节点: ${filename}")"
        ;;
    ss | shadowsocks)
        port="${1:-$(get_port)}"
        method="${2:-${ss_method_list[1]}}"
        pass="${3:-$(get_ss2022_pass "$method")}"
        tag="ss-${port}"
        filename="${tag}.json"
        node_json=$(cat <<EOF
{
  "inbounds": [
    {
      "type": "shadowsocks",
      "tag": "${tag}",
      "listen": "0.0.0.0",
      "listen_port": ${port},
      "method": "${method}",
      "password": "${pass}"
    }
  ]
}
EOF
)
        atomic_write_node "${is_conf_dir}/${filename}" "$node_json"
        manage restart &>/dev/null || true
        msg "$(_green "已添加 Shadowsocks 节点: ${filename}")"
        msg "  加密: ${method}"
        ;;
    vmess-ws-tls | vless-ws-tls | trojan-ws-tls | vmess-httpupgrade-tls | vless-httpupgrade-tls | vmess-h2-tls | vless-h2-tls | trojan-h2-tls)
        host="${1:-}"
        [[ -z $host ]] && read -rp "请输入已解析到本机的域名: " host
        [[ -z $host ]] && err "域名不能为空."
        port="${2:-$(get_port)}"
        path="${3:-/$(get_rand_hex 6)}"
        uuid=$(get_uuid)
        local base_type transport_type
        base_type="${p_lower%%-*}"
        if [[ $p_lower == *httpupgrade* ]]; then
            transport_type="httpupgrade"
        elif [[ $p_lower == *h2* ]]; then
            transport_type="http"
        else
            transport_type="ws"
        fi
        tag="${p_lower}-${host}"
        filename="${tag}.json"
        local user_json
        if [[ $base_type == "trojan" ]]; then
            user_json="[{\"password\":\"${uuid}\"}]"
        else
            user_json="[{\"uuid\":\"${uuid}\"}]"
        fi
        node_json=$(cat <<EOF
{
  "inbounds": [
    {
      "type": "${base_type}",
      "tag": "${tag}",
      "listen": "127.0.0.1",
      "listen_port": ${port},
      "users": ${user_json},
      "transport": {
        "type": "${transport_type}",
        "path": "${path}"
      }
    }
  ]
}
EOF
)
        atomic_write_node "${is_conf_dir}/${filename}" "$node_json"
        if [[ -n $is_caddy ]]; then
            load caddy.sh
            caddy_config "$p_lower"
            manage restart caddy &>/dev/null || true
        fi
        manage restart &>/dev/null || true
        msg "$(_green "已添加 ${proto} 节点: ${filename}")"
        ;;
    *)
        err "暂不支持的协议: ${proto}\n可选: ${protocol_list[*]}"
        ;;
    esac
}

change_node() {
    local name="${1:-}" opt="${2:-}" val="${3:-}"
    [[ -z $name || -z $opt ]] && err "用法: sb change <name> <port|uuid|passwd|sni|path|host> <value>"
    local f
    f=$(resolve_node_file "$name")
    [[ -z $val ]] && read -rp "请输入新的 ${opt}: " val
    local updated=""
    case $opt in
    port)
        updated=$(jq --argjson p "$val" '.inbounds[0].listen_port = $p' "$f")
        ;;
    uuid)
        updated=$(jq --arg u "$val" '.inbounds[0].users[0].uuid = $u' "$f")
        ;;
    passwd | password)
        updated=$(jq --arg p "$val" 'if .inbounds[0].users then .inbounds[0].users[0].password = $p else .inbounds[0].password = $p end' "$f")
        ;;
    sni)
        updated=$(jq --arg s "$val" '.inbounds[0].tls.server_name = $s' "$f")
        ;;
    path)
        updated=$(jq --arg p "$val" '.inbounds[0].transport.path = $p' "$f")
        ;;
    host)
        updated=$(jq --arg h "$val" '.inbounds[0].transport.headers.Host = $h' "$f")
        ;;
    *)
        err "不支持的修改字段: ${opt}"
        ;;
    esac
    atomic_write_node "$f" "$updated"
    manage restart &>/dev/null || true
    msg "$(_green "已更新节点 ${name} 的 ${opt} 为: ${val}")"
}

del_node() {
    [[ $# -eq 0 ]] && err "用法: sb del <name> [name...]"
    for name in "$@"; do
        local f
        f=$(resolve_node_file "$name")
        rm -f "$f"
        msg "$(_yellow "已删除节点: ${f}")"
    done
    manage restart &>/dev/null || true
}

show_status() {
    msg
    msg "========== ${is_brand} 运行状态 =========="
    msg "  ${is_core_name}: ${is_core_status}  ${is_core_ver}"
    msg "  ${is_panel_name}: ${is_panel_status}  ${is_panel_ver}"
    [[ -n $is_caddy ]] && msg "  caddy:    ${is_caddy_status}  ${is_caddy_ver}"
    msg "  配置目录: ${is_conf_dir}"
    msg "=================================="
    msg
}

uninstall_all() {
    read -rp "确定要卸载 ${is_brand} (${is_core_name} + ${is_panel_name}) 吗? [y/N]: " ans
    [[ ${ans,,} != "y" ]] && exit 0
    for svc in "$is_panel_name" "$is_core"; do
        if [[ -n $is_systemd ]]; then
            systemctl stop "$svc" &>/dev/null || true
            systemctl disable "$svc" &>/dev/null || true
            rm -f "/lib/systemd/system/${svc}.service"
        elif [[ -n $is_openrc ]]; then
            rc-service "$svc" stop &>/dev/null || true
            rc-update del "$svc" default &>/dev/null || true
            rm -f "/etc/init.d/${svc}"
        fi
    done
    [[ -n $is_systemd ]] && systemctl daemon-reload &>/dev/null || true
    rm -rf "$is_core_dir" "$is_log_dir" "$is_sb_bin" "$is_sh_bin"
    msg "$(_green "卸载完成.")"
}

main_menu() {
    show_status
    msg "请选择操作:"
    msg "  1) 列出节点          6) Web 面板信息"
    msg "  2) 添加节点          7) 重启 sing-box"
    msg "  3) 删除节点          8) 配置 DNS"
    msg "  4) 查看节点详情      9) 启用 BBR"
    msg "  5) 查看分享链接      0) 帮助"
    msg
    local choice
    read -rp "请输入选项 [0-9]: " choice
    case $choice in
    1) list_nodes ;;
    2) add_node ;;
    3)
        read -rp "请输入要删除的节点名: " n
        del_node "$n"
        ;;
    4)
        read -rp "请输入节点名: " n
        node_info "$n"
        ;;
    5)
        read -rp "请输入节点名: " n
        build_node_url "$(resolve_node_file "$n")"
        ;;
    6)
        load panel.sh
        panel_info
        ;;
    7) manage restart ;;
    8)
        load dns.sh
        dns_set
        ;;
    9)
        load bbr.sh
        _try_enable_bbr
        ;;
    0)
        load help.sh
        show_help
        ;;
    *) err "无效选择." ;;
    esac
}

main() {
    local action="${1:-main}"
    shift || true
    case $action in
    main) main_menu ;;
    v | version)
        msg "${is_brand} script: ${is_sh_ver}"
        msg "${is_core_name}: ${is_core_ver:-未安装}"
        msg "${is_panel_name}: ${is_panel_ver:-未安装}"
        ;;
    ip)
        get_ip
        echo "$ip"
        ;;
    pbk)
        get_pbk
        msg "PrivateKey: ${is_private_key}"
        msg "PublicKey:  ${is_public_key}"
        ;;
    get-port) get_port ;;
    ss2022) get_ss2022_pass "${1:-2022-blake3-aes-256-gcm}" ;;
    a | add) add_node "$@" ;;
    c | change) change_node "$@" ;;
    d | del | dd | ddel) del_node "$@" ;;
    i | info) node_info "$@" ;;
    url) build_node_url "$(resolve_node_file "$@")" ;;
    qr) node_qr "$@" ;;
    ls | list) list_nodes ;;
    s | status) show_status ;;
    start | stop | restart | test) manage "$action" "$@" ;;
    panel)
        load panel.sh
        panel_cmd "$@"
        ;;
    dns)
        load dns.sh
        dns_set "$@"
        ;;
    log)
        load log.sh
        log_set "$@"
        ;;
    clash-api)
        local sub="${1:-enable}" port="${2:-9090}"
        ensure_base_config
        if [[ $sub == "disable" ]]; then
            local tmp
            tmp=$(mktemp)
            jq 'del(.experimental.clash_api)' "$is_config_json" >"$tmp" && mv -f "$tmp" "$is_config_json"
            if [[ -f "${is_panel_cfg:-/etc/sing-box/panel/config.json}" ]]; then
                local pcfg="${is_panel_cfg:-/etc/sing-box/panel/config.json}"
                tmp=$(mktemp)
                jq 'del(.clash_api_url, .clash_api_secret)' "$pcfg" >"$tmp" && mv -f "$tmp" "$pcfg"
            fi
            manage restart &>/dev/null || true
            manage restart panel &>/dev/null || true
            msg "$(_green "已关闭 Clash API (面板自动平滑降级).")"
        else
            local secret
            secret=$(get_rand_hex 16)
            local tmp
            tmp=$(mktemp)
            jq --arg addr "127.0.0.1:${port}" --arg sec "$secret" \
                '.experimental.clash_api = {external_controller: $addr, secret: $sec}' \
                "$is_config_json" >"$tmp" && mv -f "$tmp" "$is_config_json"
            if [[ -f "${is_panel_cfg:-/etc/sing-box/panel/config.json}" ]]; then
                local pcfg="${is_panel_cfg:-/etc/sing-box/panel/config.json}"
                tmp=$(mktemp)
                jq --arg url "http://127.0.0.1:${port}" --arg sec "$secret" \
                    '.clash_api_url = $url | .clash_api_secret = $sec' \
                    "$pcfg" >"$tmp" && mv -f "$tmp" "$pcfg"
            fi
            manage restart &>/dev/null || true
            manage restart panel &>/dev/null || true
            msg "$(_green "已启用本地 Clash API (仅监听 127.0.0.1:${port}, 随机 secret 已同步至面板配置).")"
        fi
        ;;
    bbr)
        load bbr.sh
        _try_enable_bbr
        ;;
    u | update)
        load download.sh
        local target="${1:-core}" ver="${2:-}"
        download "$target" "$ver"
        [[ $target == "core" ]] && manage restart &>/dev/null || true
        [[ $target == "panel" ]] && manage restart panel &>/dev/null || true
        msg "$(_green "更新 ${target} 完成.")"
        ;;
    reinstall)
        bash "${is_sh_dir}/install.sh" -l
        ;;
    un | uninstall) uninstall_all ;;
    bin) "$is_core_bin" "$@" ;;
    h | help | -h | --help)
        load help.sh
        show_help "$@"
        ;;
    about)
        load help.sh
        about
        ;;
    *)
        if [[ -x $is_core_bin ]]; then
            "$is_core_bin" "$action" "$@"
        else
            load help.sh
            show_help "$action"
        fi
        ;;
    esac
}
