#!/bin/bash

is_log_level_list=(
    trace
    debug
    info
    warn
    error
    fatal
    panic
    none
    del
)

log_set() {
    local is_log_level_use=""
    if [[ -n ${1:-} ]]; then
        for v in "${is_log_level_list[@]}"; do
            if [[ ${1,,} == "$v" ]]; then
                is_log_level_use=$v
                break
            fi
        done
        if [[ -z $is_log_level_use ]]; then
            err "无法识别 log 参数: $*\n请使用 sb log [${is_log_level_list[*]}] 进行设定.\n备注: del 仅删除日志文件; none 将关闭日志输出."
        fi
        case $is_log_level_use in
        del)
            rm -rf "${is_log_dir:?}"/*.log
            msg "\n$(_green "已删除日志文件. 若要彻底禁用日志请执行: sb log none")\n"
            ;;
        none)
            rm -rf "${is_log_dir:?}"/*.log
            local tmp
            tmp=$(mktemp)
            jq '.log={"disabled":true}' "$is_config_json" >"$tmp" && mv -f "$tmp" "$is_config_json"
            ;;
        *)
            local tmp
            tmp=$(mktemp)
            jq --arg out "${is_log_dir}/access.log" --arg lvl "$is_log_level_use" \
                '.log={output:$out,level:$lvl,timestamp:true}' "$is_config_json" >"$tmp" && mv -f "$tmp" "$is_config_json"
            ;;
        esac

        manage restart &
        [[ $is_log_level_use != "del" ]] && msg "\n已更新日志级别为: $(_green "$is_log_level_use")\n"
    else
        if [[ -f "${is_log_dir}/access.log" ]]; then
            msg "\n提醒: 按 $(_green "Ctrl + C") 退出\n"
            tail -f "${is_log_dir}/access.log"
        else
            err "未找到日志文件: ${is_log_dir}/access.log"
        fi
    fi
}
