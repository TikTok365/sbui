#!/bin/bash

is_dns_list=(
    "1.1.1.1"
    "8.8.8.8"
    "h3://dns.google/dns-query"
    "h3://cloudflare-dns.com/dns-query"
    "h3://family.cloudflare-dns.com/dns-query"
    "set"
    "none"
)

dns_set_server() {
    local input="${1,,}"
    if [[ $input == *"://"* ]]; then
        local scheme host
        scheme="${input%%://*}"
        host="${input#*://}"
        host="${host%%/*}"
        case $scheme in
        tcp | udp | tls | https | quic | h3)
            is_dns_server="$host"
            is_dns_type="$scheme"
            ;;
        *)
            err "无法识别 DNS 类型: $scheme"
            ;;
        esac
    else
        is_dns_server="$input"
        is_dns_type="udp"
    fi
}

dns_set() {
    local is_dns_new=""
    if [[ -n $is_core_ver ]]; then
        if [[ $(printf "1.11.99\n%s\n" "${is_core_ver#v}" | sort -V | head -n1) == "1.11.99" ]]; then
            is_dns_new=1
        fi
    else
        # Default to sing-box 1.12+ format
        is_dns_new=1
    fi

    local is_dns_use=""
    if [[ -n ${1:-} ]]; then
        case ${1,,} in
        11 | 1111)
            is_dns_use="${is_dns_list[0]}"
            ;;
        88 | 8888)
            is_dns_use="${is_dns_list[1]}"
            ;;
        gg | google)
            is_dns_use="${is_dns_list[2]}"
            ;;
        cf | cloudflare)
            is_dns_use="${is_dns_list[3]}"
            ;;
        family)
            is_dns_use="${is_dns_list[4]}"
            ;;
        set)
            if [[ -n ${2:-} ]]; then
                is_dns_use="${2,,}"
            else
                read -rp "请输入 DNS (例如 1.1.1.1 或 https://dns.google/dns-query): " is_dns_use
            fi
            ;;
        none)
            is_dns_use="none"
            ;;
        *)
            err "无法识别 DNS 参数: $*"
            ;;
        esac
    else
        msg "\n请选择 DNS:"
        local idx=1
        for item in "${is_dns_list[@]}"; do
            msg "  ${idx}) ${item}"
            ((idx++))
        done
        local choice
        read -rp "请输入序号 [1-${#is_dns_list[@]}]: " choice
        if [[ ! $choice =~ ^[0-9]+$ ]] || ((choice < 1 || choice > ${#is_dns_list[@]})); then
            err "无效选择."
        fi
        is_dns_use="${is_dns_list[$((choice - 1))]}"
        if [[ $is_dns_use == "set" ]]; then
            read -rp "请输入 DNS: " is_dns_use
        fi
    fi

    local is_dns_use_bak="$is_dns_use"
    local tmp
    tmp=$(mktemp)

    if [[ $is_dns_use == "none" ]]; then
        jq '.dns={} | del(.route.default_domain_resolver)' "$is_config_json" >"$tmp" && mv -f "$tmp" "$is_config_json"
    elif [[ -n $is_dns_new ]]; then
        dns_set_server "$is_dns_use"
        jq --arg type "$is_dns_type" --arg server "$is_dns_server" \
            '.dns.servers=[{tag:"dns",type:$type,server:$server,domain_resolver:"local"},{tag:"local",type:"local"}] | .route.default_domain_resolver="dns"' \
            "$is_config_json" >"$tmp" && mv -f "$tmp" "$is_config_json"
    else
        jq --arg addr "$is_dns_use" \
            '.dns.servers=[{address:$addr,address_resolver:"local"},{tag:"local",address:"local"}]' \
            "$is_config_json" >"$tmp" && mv -f "$tmp" "$is_config_json"
    fi

    manage restart &
    msg "\n已更新 DNS 为: $(_green "$is_dns_use_bak")\n"
}
