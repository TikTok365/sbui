#!/bin/bash

# Caddy auto-TLS and reverse-proxy site configuration (SBUI)

caddy_config() {
    local mode="$1"
    is_caddy_site_file="${is_caddy_conf}/${host}.conf"
    case $mode in
    new)
        mkdir -p "$is_caddy_dir" "$is_caddy_dir/sites" "$is_caddy_conf"
        cat >"$is_caddyfile" <<EOF
# Managed by SBUI — do not edit manually unless you know what you are doing.
# https://caddyserver.com/docs/caddyfile/options
{
  admin off
  http_port ${is_http_port}
  https_port ${is_https_port}
}
import ${is_caddy_conf}/*.conf
import ${is_caddy_dir}/sites/*.conf
EOF
        ;;
    *ws* | *http*)
        mkdir -p "$is_caddy_conf"
        cat >"$is_caddy_site_file" <<EOF
${host}:${is_https_port} {
    reverse_proxy ${path} 127.0.0.1:${port}
    import ${is_caddy_site_file}.add
}
EOF
        ;;
    *h2*)
        mkdir -p "$is_caddy_conf"
        cat >"$is_caddy_site_file" <<EOF
${host}:${is_https_port} {
    reverse_proxy ${path} h2c://127.0.0.1:${port} {
        transport http {
            tls_insecure_skip_verify
        }
    }
    import ${is_caddy_site_file}.add
}
EOF
        ;;
    *grpc*)
        mkdir -p "$is_caddy_conf"
        cat >"$is_caddy_site_file" <<EOF
${host}:${is_https_port} {
    reverse_proxy /${path}/* h2c://127.0.0.1:${port}
    import ${is_caddy_site_file}.add
}
EOF
        ;;
    proxy)
        mkdir -p "$is_caddy_conf"
        cat >"${is_caddy_site_file}.add" <<EOF
reverse_proxy https://${proxy_site} {
    header_up Host {upstream_hostport}
}
EOF
        ;;
    panel)
        mkdir -p "$is_caddy_conf"
        local p_file="${is_caddy_conf}/panel-${host}.conf"
        cat >"$p_file" <<EOF
${host}:${is_https_port} {
    reverse_proxy ${path}* 127.0.0.1:${port}
}
EOF
        ;;
    esac

    if [[ $mode != "new" && $mode != "proxy" && $mode != "panel" ]]; then
        [[ ! -f "${is_caddy_site_file}.add" ]] && echo "# Optional extra Caddy directives for ${host}" >"${is_caddy_site_file}.add"
    fi
}
