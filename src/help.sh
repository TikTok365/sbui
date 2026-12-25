#!/bin/bash

show_help() {
    case ${1:-} in
    api | x25519 | tls | run | uuid | version | generate | check | format)
        if [[ -x $is_core_bin ]]; then
            "$is_core_bin" help "$@"
        else
            err "未安装 ${is_core_name} 内核."
        fi
        ;;
    *)
        [[ -n ${1:-} ]] && warn "未知选项 '$1'"
        msg "${is_brand} — ${is_core_name} 管理脚本 ${is_sh_ver}"
        msg "Usage: sb [command] [args...]"
        msg
        local help_info=(
            "基本:"
            "   v, version                                 显示核心与脚本版本"
            "   ip                                         显示当前主机公网 IP"
            "   pbk                                        生成 Reality 密钥对"
            "   get-port                                   获取一个随机可用端口"
            "   ss2022 [method]                            生成 Shadowsocks 2022 密码\n"
            "节点:"
            "   a, add [protocol] [args...]                添加节点配置 (写入 ${is_conf_dir})"
            "   c, change [name] [option] [value]          更改节点参数 (port/uuid/passwd/sni/path/host)"
            "   d, del [name]                              删除节点配置"
            "   dd, ddel [name...]                         批量删除节点配置"
            "   i, info [name]                             查看节点详情"
            "   url [name]                                 输出节点分享链接"
            "   qr [name]                                  在终端显示节点二维码"
            "   ls, list                                   列出全部节点\n"
            "Web 面板:"
            "   panel status|start|stop|restart            管理 sb-panel 服务"
            "   panel info                                 查看面板访问地址与状态"
            "   panel port [port]                          修改面板监听端口"
            "   panel path [path]                          修改面板安全路径前缀"
            "   panel bind [127.0.0.1|0.0.0.0]             修改面板监听地址"
            "   panel reset-pass [newpass] [newuser]       重置管理员密码\n"
            "系统与运维:"
            "   s, status                                  查看运行状态"
            "   start|stop|restart [caddy|panel]           启停/重启服务"
            "   t, test                                    校验 ${is_core_name} 配置"
            "   dns [11|88|gg|cf|family|set|none]          配置 DNS (支持 1.12+ 格式)"
            "   clash-api [enable|disable] [port]          可选开启本地 Clash API (127.0.0.1+随机secret)"
            "   log [level|del|none]                       查看或设置日志级别"
            "   bbr                                        启用 BBR 拥塞控制"
            "   u, update [core|sh|caddy|panel] [ver]      更新组件"
            "   reinstall                                  重新安装"
            "   un, uninstall                              卸载\n"
            "原生透传:"
            "   bin [...]                                  直接调用 ${is_core_bin}"
            "   [...]                                      兼容 ${is_core_name} 原生子命令 (如 generate uuid)\n"
            "其他:"
            "   h, help                                    显示此帮助信息\n"
        )
        for v in "${help_info[@]}"; do
            msg "$v"
        done
        msg "提示: CLI 与 Web 面板共用 ${is_conf_dir}/*.json, 两端修改即时互通."
        ;;
    esac
}

about() {
    msg
    msg "品牌:   ${is_brand}"
    msg "内核:   ${is_core_name} (${is_core_repo})"
    msg "仓库:   https://github.com/${is_sh_repo}"
    msg "面板:   Go 单文件嵌入式 Web 面板 (${is_panel_name})"
    msg "配置目录: ${is_conf_dir}"
    msg
}
