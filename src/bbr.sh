#!/bin/bash

_open_bbr() {
    sed -i '/net.ipv4.tcp_congestion_control/d' /etc/sysctl.conf
    sed -i '/net.core.default_qdisc/d' /etc/sysctl.conf
    echo "net.ipv4.tcp_congestion_control = bbr" >>/etc/sysctl.conf
    echo "net.core.default_qdisc = fq" >>/etc/sysctl.conf
    sysctl -p &>/dev/null
    echo
    _green "..已启用 BBR 优化..."
    echo
}

_try_enable_bbr() {
    local major minor
    major=$(uname -r | cut -d. -f1)
    minor=$(uname -r | cut -d. -f2)
    if [[ $major -eq 4 && $minor -ge 9 ]] || [[ $major -ge 5 ]]; then
        _open_bbr
    else
        err "当前内核 ($(uname -r)) 不支持 BBR 优化 (需要 Linux 4.9+)."
    fi
}
