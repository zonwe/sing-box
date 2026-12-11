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
    local v new_json log_dir
    log_dir=${is_log_dir:-/var/log/${is_core:-sing-box}}
    is_log_level_use=
    if [[ $1 ]]; then
        for v in "${is_log_level_list[@]}"; do
            [[ ${1,,} == "$v" ]] && is_log_level_use=$v && break
        done
        [[ ! $is_log_level_use ]] && {
            err "无法识别 log 参数: $* \n请使用 $is_core log [${is_log_level_list[*]}] 进行相关设定.\n备注: del 参数仅临时删除 log 文件; none 参数将不会生成 log 文件."
            return 1
        }
        case $is_log_level_use in
        del)
            [[ -d $log_dir ]] && rm -f -- "$log_dir"/*.log
            msg "\n $(_green 已临时删除 log 文件, 如果你想要完全禁止生成 log 文件请使用: $is_core log none)\n"
            ;;
        none)
            new_json=$(jq '.log = {"disabled": true}' "$is_config_json") || {
                err "生成 Log 配置失败."
                return 1
            }
            write_config "$is_config_json" "$new_json" || return 1
            [[ -d $log_dir ]] && rm -f -- "$log_dir"/*.log
            ;;
        *)
            new_json=$(jq \
                --arg output "$log_dir/access.log" \
                --arg level "$is_log_level_use" \
                '.log = {output: $output, level: $level, timestamp: true}' \
                "$is_config_json") || {
                err "生成 Log 配置失败."
                return 1
            }
            write_config "$is_config_json" "$new_json" || return 1
            ;;
        esac

        manage restart 9>&- &
        [[ $is_log_level_use != 'del' ]] && msg "\n已更新 Log 设定为: $(_green "$is_log_level_use")\n"
    else
        if [[ -f $log_dir/access.log ]]; then
            msg "\n 提醒: 按 $(_green Ctrl + C) 退出\n"
            tail -f "$log_dir/access.log"
        else
            err "无法找到 log 文件."
            return 1
        fi
    fi
}