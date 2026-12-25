#!/bin/bash

# Download / update sing-box core, SBUI scripts, Caddy, and sb-panel.

get_latest_version() {
    local target="$1" name url
    case $target in
    core)
        name="$is_core_name"
        url="https://api.github.com/repos/${is_core_repo}/releases/latest?v=$RANDOM"
        ;;
    sh | panel)
        name="${is_brand} (${target})"
        url="https://api.github.com/repos/${is_sh_repo}/releases/latest?v=$RANDOM"
        ;;
    caddy)
        name="Caddy"
        url="https://api.github.com/repos/${is_caddy_repo}/releases/latest?v=$RANDOM"
        ;;
    *)
        err "未知下载目标: $target"
        ;;
    esac
    latest_ver=$(_wget -qO- "$url" | grep tag_name | grep -E -o 'v([0-9.]+)' | head -n1 || true)
    [[ -z $latest_ver ]] && err "获取 ${name} 最新版本失败 (${url})."
}

download_file() {
    if ! _wget -t 5 -c "$link" -O "$tmpfile"; then
        rm -rf "$tmpdir"
        err "下载 ${name} 失败: ${link}"
    fi
}

download() {
    local target="$1"
    latest_ver="${2:-}"
    [[ -z $latest_ver ]] && get_latest_version "$target"

    tmpdir=$(mktemp -d 2>/dev/null || echo "/tmp/sbui-dl-$RANDOM")
    mkdir -p "$tmpdir"

    local name link tmpfile
    case $target in
    core)
        name="$is_core_name"
        tmpfile="${tmpdir}/${is_core}.tar.gz"
        link="https://github.com/${is_core_repo}/releases/download/${latest_ver}/${is_core}-${latest_ver#v}-linux-${is_arch}.tar.gz"
        download_file
        mkdir -p "${is_core_dir}/bin"
        tar zxf "$tmpfile" --strip-components 1 -C "${is_core_dir}/bin"
        chmod +x "$is_core_bin"
        ;;
    sh)
        name="${is_brand} 脚本"
        tmpfile="${tmpdir}/sh.tar.gz"
        link="https://github.com/${is_sh_repo}/releases/download/${latest_ver}/code.tar.gz"
        download_file
        mkdir -p "$is_sh_dir"
        tar zxf "$tmpfile" -C "$is_sh_dir"
        chmod +x "${is_sh_dir}/sb.sh"
        ln -sf "${is_sh_dir}/sb.sh" "$is_sb_bin"
        ln -sf "${is_sh_dir}/sb.sh" "$is_sh_bin"
        ;;
    panel)
        name="${is_panel_name}"
        tmpfile="${tmpdir}/${is_panel_name}"
        link="https://github.com/${is_sh_repo}/releases/download/${latest_ver}/${is_panel_name}-linux-${is_arch}"
        download_file
        mkdir -p "${is_core_dir}/bin"
        mv -f "$tmpfile" "$is_panel_bin"
        chmod +x "$is_panel_bin"
        ;;
    caddy)
        name="Caddy"
        tmpfile="${tmpdir}/caddy.tar.gz"
        link="https://github.com/${is_caddy_repo}/releases/download/${latest_ver}/caddy_${latest_ver#v}_linux_${is_arch}.tar.gz"
        download_file
        tar zxf "$tmpfile" -C "$tmpdir"
        cp -f "${tmpdir}/caddy" "$is_caddy_bin"
        chmod +x "$is_caddy_bin"
        ;;
    *)
        rm -rf "$tmpdir"
        err "未知下载目标: $target"
        ;;
    esac

    rm -rf "$tmpdir"
    unset latest_ver
}
