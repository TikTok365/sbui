#!/bin/bash

# Generate systemd unit or OpenRC init script for sing-box, caddy, and sb-panel.

install_service() {
    local svc="$1"
    if [[ -n $is_systemd ]]; then
        install_service_systemd "$svc"
    elif [[ -n $is_openrc ]]; then
        install_service_openrc "$svc"
    else
        err "未检测到 systemd 或 OpenRC."
    fi
}

install_service_systemd() {
    local svc="$1"
    case $svc in
    "$is_core")
        cat >"/lib/systemd/system/${is_core}.service" <<EOF
[Unit]
Description=${is_core_name} Service (${is_brand})
Documentation=https://sing-box.sagernet.org/
After=network.target nss-lookup.target

[Service]
User=root
NoNewPrivileges=true
ExecStart=${is_core_bin} run -c ${is_config_json} -C ${is_conf_dir}
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
        ;;
    caddy)
        cat >/lib/systemd/system/caddy.service <<EOF
[Unit]
Description=Caddy Web Server (${is_brand})
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=root
Group=root
ExecStart=${is_caddy_bin} run --environ --config ${is_caddyfile} --adapter caddyfile
ExecReload=${is_caddy_bin} reload --config ${is_caddyfile} --adapter caddyfile
TimeoutStopSec=5s
LimitNPROC=10000
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
        ;;
    "$is_panel_name" | panel)
        svc="$is_panel_name"
        cat >"/lib/systemd/system/${is_panel_name}.service" <<EOF
[Unit]
Description=SBUI Web Panel (${is_panel_name})
After=network.target ${is_core}.service

[Service]
User=root
ExecStart=${is_panel_bin} -config ${is_panel_conf}
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
PrivateTmp=true
ProtectSystem=full
ReadWritePaths=${is_core_dir} ${is_log_dir}

[Install]
WantedBy=multi-user.target
EOF
        ;;
    *)
        err "未知服务: $svc"
        ;;
    esac

    systemctl enable "$svc" &>/dev/null || true
    systemctl daemon-reload &>/dev/null || true
}

install_service_openrc() {
    local svc="$1"
    case $svc in
    "$is_core")
        cat >"/etc/init.d/${is_core}" <<EOF
#!/sbin/openrc-run

name="${is_core_name}"
description="${is_core_name} Service (${is_brand})"

command="${is_core_bin}"
command_args="run -c ${is_config_json} -C ${is_conf_dir}"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="${is_log_dir}/access.log"
error_log="${is_log_dir}/error.log"

supervisor=supervise-daemon

depend() {
    need net
    after firewall
}
EOF
        chmod +x "/etc/init.d/${is_core}"
        ;;
    caddy)
        cat >/etc/init.d/caddy <<EOF
#!/sbin/openrc-run

name="Caddy"
description="Caddy web server (${is_brand})"

command="${is_caddy_bin}"
command_args="run --environ --config ${is_caddyfile} --adapter caddyfile"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"

supervisor=supervise-daemon

depend() {
    need net
    after firewall
}
EOF
        chmod +x /etc/init.d/caddy
        ;;
    "$is_panel_name" | panel)
        svc="$is_panel_name"
        cat >"/etc/init.d/${is_panel_name}" <<EOF
#!/sbin/openrc-run

name="${is_panel_name}"
description="SBUI Web Panel"

command="${is_panel_bin}"
command_args="-config ${is_panel_conf}"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="${is_log_dir}/panel.log"
error_log="${is_log_dir}/panel-error.log"

supervisor=supervise-daemon

depend() {
    need net
    after firewall ${is_core}
}
EOF
        chmod +x "/etc/init.d/${is_panel_name}"
        ;;
    *)
        err "未知服务: $svc"
        ;;
    esac

    rc-update add "$svc" default &>/dev/null || true
}
