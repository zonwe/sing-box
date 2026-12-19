#!/bin/bash

audit_usage() {
    msg "\n流量审计:"
    msg "   $is_core audit enable [listen] [port]          启用审计或更新监听 (默认 127.0.0.1:9091)"
    msg "   $is_core audit status                          查看服务与采集状态"
    msg "   $is_core audit url                             显示前端访问地址"
    msg "   $is_core audit token                           显示前端访问令牌"
    msg "   $is_core audit start|stop|restart              管理审计服务"
    msg "   $is_core audit set <option> <value>             修改 listen/port/retention/interval/idle/refresh/token/trusted-proxies"
    msg "   $is_core audit export [csv|json] [range] [file] 导出数据 (range: 1h/6h/24h/7d/30d/all 或 start..end)"
    msg "   $is_core audit report [csv|json] [range] [file] 按 IP/配置汇总并导出用量"
    msg "   $is_core audit config-report [csv|json] [range] [file] 按配置文件汇总并导出用量"
    msg "   $is_core audit purge <days>                    删除指定天数以前的数据 (0 表示清空全部历史)"
    msg "   $is_core audit disable                         停止并禁用服务, 保留配置和数据"
    msg "   $is_core audit uninstall [-y]                  卸载审计服务并删除全部审计数据\n"
}

audit_require_root() {
    [[ $EUID != 0 ]] && err "此操作需要 root 权限."
}

audit_random_token() {
    head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'
}

audit_config_get() {
    jq -r "$1 // empty" "$is_audit_config" 2>/dev/null
}

audit_validate_port() {
    [[ $(is_test port "$1") ]] || err "端口必须在 1 到 65535 之间."
}

# 归一化并校验 IPv4/IPv6/localhost 监听地址 (支持去方括号)
audit_normalize_listen() {
    local value=$1
    if [[ $value == \[*\] ]]; then
        value=${value#\[}
        value=${value%\]}
    fi
    printf '%s' "$value"
}

audit_validate_listen() {
    local raw=$1 value part i left right count=0
    local -a groups=()
    [[ $raw == localhost ]] && return 0
    if [[ $raw == \[*\] ]]; then
        value=${raw#\[}
        value=${value%\]}
        [[ $value == *:* ]] || err "监听地址格式无效: $raw"
    else
        value=$raw
    fi
    if [[ $value =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        for i in 1 2 3 4; do
            part=${BASH_REMATCH[$i]}
            if [[ $part == 0?* ]] || ((10#$part > 255)); then
                err "监听地址格式无效: $raw"
            fi
        done
        return 0
    fi
    if [[ $value == *:* && $value =~ ^[0-9a-fA-F:]+$ ]]; then
        [[ $value == *:::* ]] && err "监听地址格式无效: $raw"
        [[ $value == :* && $value != ::* ]] && err "监听地址格式无效: $raw"
        [[ $value == *: && $value != *:: ]] && err "监听地址格式无效: $raw"
        if [[ $value == *::* ]]; then
            left=${value%%::*}
            right=${value#*::}
            [[ $right == *::* ]] && err "监听地址格式无效: $raw"
            if [[ $left ]]; then
                IFS=: read -r -a groups <<<"$left"
                for part in "${groups[@]}"; do
                    [[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || err "监听地址格式无效: $raw"
                    ((count++))
                done
            fi
            if [[ $right ]]; then
                IFS=: read -r -a groups <<<"$right"
                for part in "${groups[@]}"; do
                    [[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || err "监听地址格式无效: $raw"
                    ((count++))
                done
            fi
            ((count < 8)) && return 0
            err "监听地址格式无效: $raw"
        fi
        IFS=: read -r -a groups <<<"$value"
        for part in "${groups[@]}"; do
            [[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || err "监听地址格式无效: $raw"
            ((count++))
        done
        ((count == 8)) && return 0
    fi
    err "监听地址仅支持 IPv4、IPv6 或 localhost: $raw"
}

# 将监听地址格式化为 URL 主机部分 (mode=loopback|display)
audit_format_host() {
    local host=$1 mode=${2:-loopback}
    host=${host#\[}
    host=${host%\]}
    if [[ $mode == display ]]; then
        case $host in
        0.0.0.0 | ::) printf '服务器IP' ;;
        *:*) printf '[%s]' "$host" ;;
        *) printf '%s' "$host" ;;
        esac
    else
        case $host in
        0.0.0.0) printf '127.0.0.1' ;;
        ::) printf '[::1]' ;;
        *:*) printf '[%s]' "$host" ;;
        *) printf '%s' "$host" ;;
        esac
    fi
}

audit_install_python() {
    if type -P python3 &>/dev/null && python3 -c 'import sqlite3' &>/dev/null; then
        return
    fi
    msg "\n正在安装流量审计依赖: python3"
    case $cmd in
    *apk)
        apk update &>/dev/null
        apk add python3 &>/dev/null
        ;;
    *zypper)
        zypper --non-interactive refresh &>/dev/null
        zypper --non-interactive install python3 &>/dev/null
        ;;
    *dnf)
        dnf install -y python3 &>/dev/null || {
            dnf install -y epel-release &>/dev/null
            dnf install -y python3 &>/dev/null
        }
        ;;
    *yum)
        yum install -y python3 &>/dev/null || {
            yum install -y epel-release &>/dev/null
            yum install -y python3 &>/dev/null
        }
        ;;
    *apt-get)
        apt-get update &>/dev/null
        apt-get install -y python3 &>/dev/null
        ;;
    *)
        err "无法识别包管理器, 请手动安装 python3 (需包含 sqlite3 模块)."
        ;;
    esac
    if ! type -P python3 &>/dev/null || ! python3 -c 'import sqlite3' &>/dev/null; then
        err "安装 python3 失败, 请手动安装后重试."
    fi
}

audit_service_action() {
    local action=$1
    local quiet=$2
    local action_err= result=0
    if [[ $is_systemd ]]; then
        if [[ $quiet ]]; then
            systemctl "$action" "$is_audit_name" 2>/dev/null || result=$?
        else
            action_err=$(systemctl "$action" "$is_audit_name" 2>&1) || result=$?
        fi
    elif [[ $is_openrc ]]; then
        case $action in
        enable)
            if [[ $quiet ]]; then
                rc-update add "$is_audit_name" default 2>/dev/null || result=$?
            else
                action_err=$(rc-update add "$is_audit_name" default 2>&1) || result=$?
            fi
            ;;
        disable)
            if [[ $quiet ]]; then
                rc-update del "$is_audit_name" default 2>/dev/null || result=$?
            else
                action_err=$(rc-update del "$is_audit_name" default 2>&1) || result=$?
            fi
            ;;
        *)
            if [[ $quiet ]]; then
                rc-service "$is_audit_name" "$action" 2>/dev/null || result=$?
            else
                action_err=$(rc-service "$is_audit_name" "$action" 2>&1) || result=$?
            fi
            ;;
        esac
    fi
    [[ $quiet ]] && return $result
    if [[ $result == 0 ]]; then
        _green "\n审计服务已${action}.\n"
    else
        err "审计服务执行 $action 失败, 请使用 $is_core audit status 查看状态.${action_err:+ ($action_err)}"
    fi
}

_audit_local_wget() {
    # 清除代理环境变量而非依赖 --no-proxy, 兼容 Alpine BusyBox wget 并防令牌外泄.
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
    _wget "$@"
}

audit_service_is_ready() {
    local listen=$1
    local port=$2
    local health_host=$listen
    local attempt
    local max_attempts=${is_audit_ready_timeout:-60}
    local inactive_streak=0
    [[ $max_attempts =~ ^[0-9]+$ && $max_attempts -ge 1 ]] || max_attempts=60
    health_host=${listen#\[}
    health_host=${health_host%\]}
    case $health_host in
    0.0.0.0) health_host=127.0.0.1 ;;
    ::) health_host="[::1]" ;;
    *:*) health_host="[$health_host]" ;;
    esac
    for ((attempt = 1; attempt <= max_attempts; attempt++)); do
        sleep 1
        if [[ $is_systemd ]]; then
            if ! systemctl is-active --quiet "$is_audit_name"; then
                inactive_streak=$((inactive_streak + 1))
                ((inactive_streak >= 5)) && return 1
                continue
            fi
        elif [[ $is_openrc ]]; then
            if ! rc-service "$is_audit_name" status &>/dev/null; then
                inactive_streak=$((inactive_streak + 1))
                ((inactive_streak >= 5)) && return 1
                continue
            fi
        fi
        inactive_streak=0
        (_audit_local_wget -qO- -t 1 -T 2 "http://$health_host:$port/api/health" 2>/dev/null) |
            jq -e '.ok == true' &>/dev/null && return 0
    done
    return 1
}

audit_sync_permissions() {
    local audit_user=${is_audit_user:-$is_audit_name}
    id -u "$audit_user" &>/dev/null || return 0
    if [[ -d $is_audit_dir ]]; then
        chown -R "root:$audit_user" "$is_audit_dir" 2>/dev/null
        chmod 750 "$is_audit_dir" 2>/dev/null
    fi
    if [[ -f $is_audit_config ]]; then
        chown "root:$audit_user" "$is_audit_config" 2>/dev/null
        chmod 640 "$is_audit_config" 2>/dev/null
    fi
    if [[ -d $is_audit_data_dir ]]; then
        chown -R "$audit_user:$audit_user" "$is_audit_data_dir" 2>/dev/null
        chmod 750 "$is_audit_data_dir" 2>/dev/null
    fi
}

# systemd 下优先以低权限审计用户执行 --check/--purge, 未降权时用 trap 兜底修复 WAL/SHM 属主.
_audit_run_python() {
    local audit_user=${is_audit_user:-$is_audit_name}
    if [[ $is_systemd && $EUID == 0 && $audit_user ]] && id -u "$audit_user" &>/dev/null; then
        if type -P runuser &>/dev/null; then
            runuser -u "$audit_user" -- python3 "$is_audit_server" "$@"
            return $?
        elif type -P su &>/dev/null; then
            local cmd_str
            printf -v cmd_str '%q ' python3 "$is_audit_server" "$@"
            su -s /bin/sh "$audit_user" -c "$cmd_str"
            return $?
        fi
    fi
    (
        trap 'audit_sync_permissions' EXIT
        python3 "$is_audit_server" "$@"
    )
}

_audit_update_config() {
    local jq_filter=$1 new_listen=$2 new_port=$3 skip_restart=${4:-0}
    shift 4
    (
        local cfg_dir config_tmp= config_backup= check_err audit_user=${is_audit_user:-$is_audit_name}
        trap 'rm -f -- "$config_tmp" "$config_backup"' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        cfg_dir=$(dirname -- "$is_audit_config")
        config_tmp=$(mktemp "$cfg_dir/.config.tmp.XXXXXX") || {
            err "无法创建临时配置文件."
            exit 1
        }
        config_backup=$(mktemp "$cfg_dir/.config.bak.XXXXXX") || {
            err "无法创建配置备份文件."
            exit 1
        }
        chmod 600 "$config_tmp" "$config_backup"
        if ! cp -f "$is_audit_config" "$config_backup"; then
            err "备份审计配置失败."
            exit 1
        fi
        if ! jq "$@" "$jq_filter" "$is_audit_config" >"$config_tmp" || [[ ! -s $config_tmp ]]; then
            err "写入审计配置失败."
            exit 1
        fi
        if id -u "$audit_user" &>/dev/null; then
            chown "root:$audit_user" "$config_tmp" 2>/dev/null
        fi
        chmod 640 "$config_tmp"
        if ! check_err=$(_audit_run_python --config "$config_tmp" --check 2>&1); then
            err "新配置验证失败.${check_err:+ ($check_err)}"
            exit 1
        fi
        mv -f "$config_tmp" "$is_audit_config"
        config_tmp=
        audit_sync_permissions
        if [[ $skip_restart != 1 ]]; then
            if ! audit_service_action restart quiet || ! audit_service_is_ready "$new_listen" "$new_port"; then
                mv -f "$config_backup" "$is_audit_config"
                config_backup=
                audit_sync_permissions
                audit_service_action restart quiet
                err "审计服务无法使用新配置启动, 已恢复原配置."
                exit 1
            fi
        fi
        exit 0
    )
}

# 按主机内存与 CPU 分层计算审计采集与 SQLite 内存参数 (与 server.py 字段完全一致).
audit_detect_profile() {
    local meminfo=${is_audit_meminfo_file:-/proc/meminfo}
    local cpuinfo=${is_audit_cpuinfo_file:-/proc/cpuinfo}
    local mem_kb= mem_mb= cpus=
    if [[ -r $meminfo ]]; then
        mem_kb=$(awk '/^MemTotal:[[:space:]]+[0-9]+/ {print $2; exit}' "$meminfo" 2>/dev/null)
        [[ $mem_kb =~ ^[0-9]+$ ]] && mem_mb=$((mem_kb / 1024))
    fi
    # 读取 /proc/meminfo 失败时回退中配档.
    if [[ ! $mem_mb ]]; then
        audit_poll_interval=3
        audit_flush_interval=5
        audit_sqlite_mmap_mb=128
        audit_sqlite_cache_mb=16
        audit_sqlite_reader_cache_mb=8
        audit_sqlite_read_slots=6
        audit_sqlite_temp_store=memory
        return 0
    fi
    if type -P nproc &>/dev/null; then
        cpus=$(nproc 2>/dev/null)
    fi
    if [[ ! $cpus =~ ^[0-9]+$ ]] && [[ -r $cpuinfo ]]; then
        cpus=$(grep -c '^processor[[:space:]]*:' "$cpuinfo" 2>/dev/null)
    fi
    [[ $cpus =~ ^[0-9]+$ && $cpus -ge 1 ]] || cpus=2
    if ((mem_mb <= 1024 || cpus <= 1)); then
        audit_poll_interval=5
        audit_flush_interval=10
        audit_sqlite_mmap_mb=64
        audit_sqlite_cache_mb=8
        audit_sqlite_reader_cache_mb=4
        audit_sqlite_read_slots=4
        audit_sqlite_temp_store=file
    elif ((mem_mb <= 4096)); then
        audit_poll_interval=3
        audit_flush_interval=5
        audit_sqlite_mmap_mb=128
        audit_sqlite_cache_mb=16
        audit_sqlite_reader_cache_mb=8
        audit_sqlite_read_slots=6
        audit_sqlite_temp_store=memory
    else
        audit_poll_interval=2
        audit_flush_interval=5
        audit_sqlite_mmap_mb=256
        audit_sqlite_cache_mb=32
        audit_sqlite_reader_cache_mb=16
        audit_sqlite_read_slots=6
        audit_sqlite_temp_store=memory
    fi
}

audit_controller_url() {
    local controller=$1
    controller=${controller#http://}
    controller=${controller#https://}
    case $controller in
    0.0.0.0:*)
        controller=127.0.0.1:${controller##*:}
        ;;
    "[::]:"*)
        controller="[::1]:${controller##*:}"
        ;;
    :*)
        controller=127.0.0.1$controller
        ;;
    esac
    msg "http://$controller"
}

audit_enable() {
    audit_require_root
    local requested_listen=$1
    local requested_port=$2
    local listen=${requested_listen:-127.0.0.1}
    local port=${requested_port:-9091}
    local controller controller_secret collector_url web_token managed_clash_api=false
    local config_tmp config_changed core_backup core_changed current_listen current_port cfg_dir core_dir check_err

    if [[ -f $is_audit_config ]]; then
        current_listen=$(audit_config_get '.listen')
        current_port=$(audit_config_get '.port')
        [[ ! $requested_listen ]] && listen=$current_listen
        [[ ! $requested_port ]] && port=$current_port
    fi

    audit_validate_listen "$listen"
    listen=${listen#\[}
    listen=${listen%\]}
    audit_validate_port "$port"
    audit_install_python
    [[ -f $is_audit_server ]] || err "找不到审计服务程序: $is_audit_server"

    if [[ -f $is_audit_config ]]; then
        msg "\n检测到已有审计配置, 将重新安装并启动服务."
        if [[ $requested_listen || $requested_port ]]; then
            if [[ $port != "$current_port" && $(is_test port_used "$port") ]]; then
                err "前端端口 ($port) 已被占用, 请指定其他端口: $is_core audit enable $listen <port>"
            fi
            _audit_update_config '.listen = $listen | .port = $port' "$listen" "$port" 1 \
                --arg listen "$listen" --argjson port "$port" || exit 1
            config_changed=1
        fi
        load systemd.sh
        install_service "$is_audit_name" &>/dev/null
        audit_service_action enable quiet
        if (! audit_service_action restart quiet && ! audit_service_action start quiet) ||
            ! audit_service_is_ready "$listen" "$port"; then
            if [[ $config_changed ]]; then
                _audit_update_config '.listen = $listen | .port = $port' "$current_listen" "$current_port" 0 \
                    --arg listen "$current_listen" --argjson port "$current_port" &>/dev/null
                err "审计服务无法使用新监听配置启动, 已恢复原配置."
            fi
            err "审计服务启动失败, 请运行: $is_core audit status"
        fi
        [[ $config_changed ]] && _green "\n审计监听已更新: $listen:$port\n"
        audit_status
        return
    fi

    if [[ $(is_test port_used "$port") ]]; then
        err "前端端口 ($port) 已被占用, 请指定其他端口: $is_core audit enable $listen <port>"
    fi

    controller=$(jq -r '.experimental.clash_api.external_controller // empty' "$is_config_json")
    controller_secret=$(jq -r '.experimental.clash_api.secret // empty' "$is_config_json")
    if [[ ! $controller ]]; then
        controller=127.0.0.1:9090
        if [[ $(is_test port_used 9090) ]]; then
            get_port
            controller=127.0.0.1:$tmp_port
        fi
        controller_secret=$(audit_random_token)
        [[ $controller_secret ]] || err "生成 sing-box API 令牌失败."
        core_dir=$(dirname -- "$is_config_json")
        core_backup=$(mktemp "$core_dir/.config.bak.XXXXXX") || err "无法备份 sing-box 配置."
        chmod 600 "$core_backup"
        cp -f "$is_config_json" "$core_backup"
        config_tmp=$(mktemp "$core_dir/.config.tmp.XXXXXX") || {
            rm -f "$core_backup"
            err "无法创建临时配置文件."
        }
        chmod 600 "$config_tmp"
        jq --arg controller "$controller" --arg secret "$controller_secret" '
            .experimental = (.experimental // {}) |
            .experimental.clash_api = ((.experimental.clash_api // {}) + {
                external_controller: $controller,
                secret: $secret
            })
        ' "$is_config_json" >"$config_tmp" || {
            rm -f "$config_tmp" "$core_backup"
            err "更新 sing-box 管理 API 配置失败."
        }
        mv -f "$config_tmp" "$is_config_json"
        if ! "$is_core_bin" check -c "$is_config_json" -C "$is_conf_dir" &>/dev/null; then
            mv -f "$core_backup" "$is_config_json"
            err "sing-box 不接受 Clash API 配置; 当前核心可能未包含 with_clash_api 支持."
        fi
        managed_clash_api=true
        core_changed=1
    elif [[ $controller == 0.0.0.0:* && ! $controller_secret ]]; then
        warn "现有 sing-box 管理 API 暴露在 0.0.0.0 且未设置 secret; 请尽快加固该配置."
    fi

    collector_url=$(audit_controller_url "$controller")
    web_token=$(audit_random_token)
    [[ $web_token ]] || err "生成前端访问令牌失败."
    audit_detect_profile
    mkdir -p "$is_audit_dir" "$is_audit_data_dir"
    chmod 750 "$is_audit_dir" "$is_audit_data_dir"
    cfg_dir=$(dirname -- "$is_audit_config")
    config_tmp=$(mktemp "$cfg_dir/.config.tmp.XXXXXX") || {
        [[ $core_backup && -f $core_backup ]] && mv -f "$core_backup" "$is_config_json"
        err "无法创建审计临时配置文件."
    }
    chmod 600 "$config_tmp"
    jq -n \
        --arg listen "$listen" \
        --argjson port "$port" \
        --arg database "$is_audit_database" \
        --arg config_dir "$is_conf_dir" \
        --arg collector_url "$collector_url" \
        --arg collector_secret "$controller_secret" \
        --arg web_token "$web_token" \
        --arg managed_controller "$controller" \
        --argjson managed_clash_api "$managed_clash_api" \
        --argjson poll_interval "$audit_poll_interval" \
        --argjson flush_interval "$audit_flush_interval" \
        --argjson sqlite_mmap_mb "$audit_sqlite_mmap_mb" \
        --argjson sqlite_cache_mb "$audit_sqlite_cache_mb" \
        --argjson sqlite_reader_cache_mb "$audit_sqlite_reader_cache_mb" \
        --argjson sqlite_read_slots "$audit_sqlite_read_slots" \
        --arg sqlite_temp_store "$audit_sqlite_temp_store" \
        '{
            version: 1,
            listen: $listen,
            port: $port,
            database: $database,
            config_dir: $config_dir,
            collector_url: $collector_url,
            collector_secret: $collector_secret,
            web_token: $web_token,
            poll_interval: $poll_interval,
            flush_interval: $flush_interval,
            idle_interval: 5,
            refresh_interval: 15,
            cache_seconds: 3,
            retention_days: 90,
            sqlite_mmap_mb: $sqlite_mmap_mb,
            sqlite_cache_mb: $sqlite_cache_mb,
            sqlite_reader_cache_mb: $sqlite_reader_cache_mb,
            sqlite_read_slots: $sqlite_read_slots,
            sqlite_temp_store: $sqlite_temp_store,
            managed_clash_api: $managed_clash_api,
            managed_controller: $managed_controller
        }' >"$config_tmp" || {
        rm -f "$config_tmp"
        [[ $core_backup && -f $core_backup ]] && mv -f "$core_backup" "$is_config_json"
        err "生成审计配置失败."
    }
    mv -f "$config_tmp" "$is_audit_config"
    audit_sync_permissions

    if ! check_err=$(_audit_run_python --config "$is_audit_config" --check 2>&1); then
        rm -f "$is_audit_config"
        [[ $core_backup && -f $core_backup ]] && mv -f "$core_backup" "$is_config_json"
        err "审计服务配置验证失败.${check_err:+ ($check_err)}"
    fi

    load systemd.sh
    install_service "$is_audit_name" &>/dev/null
    [[ $core_changed ]] && manage restart 9>&- &>/dev/null
    if (! audit_service_action restart quiet && ! audit_service_action start quiet) ||
        ! audit_service_is_ready "$listen" "$port"; then
        # 回滚删除配置前先停止并禁用刚拉起的审计服务 (兼容 systemd/OpenRC), 避免残留进程持续报错.
        audit_service_action stop quiet
        audit_service_action disable quiet
        [[ $core_backup && -f $core_backup ]] && {
            mv -f "$core_backup" "$is_config_json"
            manage restart 9>&- &>/dev/null
        }
        rm -f "$is_audit_config"
        err "审计服务启动失败, 请运行: $is_core audit status"
    fi
    rm -f "$core_backup"
    _green "\n流量审计已启用."
    audit_url
    msg "访问令牌: $(_yellow "$web_token")"
    [[ $listen == 127.0.0.1 || $listen == localhost ]] && msg "远程访问建议使用 SSH 端口转发, 不要直接暴露无 TLS 的页面."
    msg
}

audit_url() {
    [[ -f $is_audit_config ]] || err "流量审计尚未启用, 请先运行: $is_core audit enable"
    local listen port show_host
    listen=$(audit_config_get '.listen')
    port=$(audit_config_get '.port')
    show_host=$(audit_format_host "$listen" display)
    msg "\n审计页面: $(_green "http://$show_host:$port/")\n"
}

audit_token() {
    [[ -f $is_audit_config ]] || err "流量审计尚未启用."
    msg "\n审计访问令牌: $(_yellow "$(audit_config_get '.web_token')")\n"
}

audit_status() {
    if [[ ! -f $is_audit_config ]]; then
        msg "\n流量审计: $(_red_bg 未启用)"
        msg "启用命令: $is_core audit enable\n"
        return
    fi
    local service_status health="" health_host listen port retention_days interval idle_interval refresh_interval token summary=""
    if [[ $is_systemd ]]; then
        service_status=$(systemctl is-active "$is_audit_name" 2>/dev/null)
    elif [[ $is_openrc ]]; then
        service_status=$(rc-service "$is_audit_name" status 2>/dev/null | grep -qi started && echo active)
    fi
    IFS=$'\t' read -r listen port retention_days interval idle_interval refresh_interval token < <(
        jq -r '[(.listen // ""), (.port // ""), (.retention_days // ""), (.poll_interval // 1), (.idle_interval // 5), (.refresh_interval // 15), (.web_token // "")] | @tsv' \
            "$is_audit_config" 2>/dev/null
    )
    health_host=$(audit_format_host "$listen" loopback)
    if [[ $service_status == active ]]; then
        service_status=$(_green running)
        health=$(_audit_local_wget -qO- -T 5 "http://$health_host:$port/api/health" 2>/dev/null)
        summary=$(_audit_local_wget -qO- -T 5 --header="Authorization: Bearer $token" "http://$health_host:$port/api/summary?range=24h" 2>/dev/null)
    else
        service_status=$(_red_bg stopped)
    fi
    msg "\n流量审计: $service_status"
    msg "监听地址: $listen:$port"
    msg "数据保留: $retention_days 天"
    msg "采集间隔: ${interval:-1} 秒, 空闲时 ${idle_interval:-5} 秒"
    msg "页面刷新: ${refresh_interval:-15} 秒 (页面在后台时暂停)"
    if [[ $(jq -r '.ok // false' <<<"$health" 2>/dev/null) == true ]]; then
        msg "前端服务: $(_green 可访问)"
    else
        msg "前端服务: $(_red 不可访问)"
    fi
    if [[ $(jq -r '.collector.connected // false' <<<"$summary" 2>/dev/null) == true ]]; then
        msg "数据采集: $(_green 正常)"
    else
        msg "数据采集: $(_red 异常)"
        [[ $summary ]] && msg "采集错误: $(jq -r '.collector.last_error // "未知错误"' <<<"$summary")"
    fi
    audit_url
}

audit_set() {
    audit_require_root
    [[ -f $is_audit_config ]] || err "流量审计尚未启用."
    local option=$1 value=$2 current_listen current_port new_listen new_port jq_filter jq_type=--argjson
    [[ $option && $value ]] || err "正确使用: $is_core audit set <listen|port|retention|interval|idle|refresh|token|trusted-proxies> <value>"
    # 先完成所有参数校验再创建临时文件, 避免校验失败时残留临时文件.
    case $option in
    listen)
        audit_validate_listen "$value"
        value=${value#\[}
        value=${value%\]}
        jq_filter='.listen = $value'
        jq_type=--arg
        ;;
    port)
        audit_validate_port "$value"
        value=$((10#$value))
        current_port=$(audit_config_get '.port')
        if [[ $value != "$current_port" && $(is_test port_used "$value") ]]; then
            err "端口 ($value) 已被占用."
        fi
        jq_filter='.port = $value'
        ;;
    retention)
        [[ $value =~ ^[0-9]+$ && 10#$value -ge 1 && 10#$value -le 3650 ]] || err "retention 必须为 1 到 3650 天."
        value=$((10#$value))
        jq_filter='.retention_days = $value'
        ;;
    interval)
        [[ $value =~ ^[0-9]+$ && 10#$value -ge 1 && 10#$value -le 60 ]] || err "interval 必须为 1 到 60 秒."
        value=$((10#$value))
        jq_filter='.poll_interval = $value'
        ;;
    idle)
        [[ $value =~ ^[0-9]+$ && 10#$value -ge 0 && 10#$value -le 60 ]] || err "idle 必须为 0 到 60 秒 (0 表示不降频)."
        value=$((10#$value))
        jq_filter='.idle_interval = $value'
        ;;
    refresh)
        [[ $value =~ ^[0-9]+$ && 10#$value -ge 5 && 10#$value -le 3600 ]] || err "refresh 必须为 5 到 3600 秒."
        value=$((10#$value))
        jq_filter='.refresh_interval = $value'
        ;;
    token)
        [[ $value == reset ]] && value=$(audit_random_token)
        [[ ${#value} -ge 16 ]] || err "访问令牌至少需要 16 个字符, 或使用 reset 自动生成."
        jq_filter='.web_token = $value'
        jq_type=--arg
        ;;
    trusted-proxies)
        if [[ ${value,,} == none ]]; then
            value='[]'
        else
            [[ $value =~ ^[0-9a-fA-F.:/,]+$ ]] || err "trusted-proxies 仅支持逗号分隔的 IP/CIDR 列表, 或 none 清空."
            value=$(printf '%s' "$value" | tr ',' '\n' | jq -Rn '[inputs | select(length > 0)]') || err "解析 trusted-proxies 失败."
        fi
        jq_filter='.trusted_proxies = $value'
        jq_type=--argjson
        ;;
    *)
        err "无法识别配置项 ($option)."
        ;;
    esac
    current_listen=$(jq -r '.listen // "127.0.0.1"' "$is_audit_config" 2>/dev/null)
    [[ $current_port ]] || current_port=$(jq -r '.port // 9091' "$is_audit_config" 2>/dev/null)
    new_listen=$current_listen
    new_port=$current_port
    [[ $option == listen ]] && new_listen=$value
    [[ $option == port ]] && new_port=$value
    _audit_update_config "$jq_filter" "$new_listen" "$new_port" 0 "$jq_type" value "$value" || return 1
    _green "\n审计配置已更新: $option\n"
}

audit_export() {
    [[ -f $is_audit_config ]] || err "流量审计尚未启用."
    local format=${1:-csv}
    local range=${2:-24h}
    local output=$3
    local view=$4
    local listen port token url output_tmp endpoint=export name_part=connections query_range timeout_s
    local custom_start custom_end
    case $view in
    usage)
        endpoint=usage-export
        name_part=usage
        ;;
    config)
        endpoint=config-usage-export
        name_part=config-usage
        ;;
    esac
    [[ $format == csv || $format == json ]] || err "导出格式仅支持 csv 或 json."
    if [[ $range == *".."* ]]; then
        custom_start=${range%%..*}
        custom_end=${range#*..}
        [[ $custom_start && $custom_end && $custom_end != *".."* ]] || err "自定义时间范围格式应为 start..end (不能包含空格)."
        [[ $custom_start =~ [[:space:]] || $custom_end =~ [[:space:]] ]] && err "自定义时间范围不能包含空格."
        custom_start=${custom_start//+/%2B}
        custom_end=${custom_end//+/%2B}
        query_range="start=$custom_start&end=$custom_end"
    elif [[ $range =~ ^(1h|6h|24h|7d|30d|all)$ ]]; then
        query_range="range=$range"
    else
        err "时间范围仅支持 1h/6h/24h/7d/30d/all 或 start..end."
    fi
    [[ ! $output ]] && output="$PWD/sing-box-audit-$name_part-$(date +%Y%m%d-%H%M%S).$format"
    port=$(audit_config_get '.port')
    listen=$(audit_config_get '.listen')
    listen=${listen#\[}
    listen=${listen%\]}
    case $listen in
    0.0.0.0) listen=127.0.0.1 ;;
    ::) listen="[::1]" ;;
    *:*) listen="[$listen]" ;;
    esac
    token=$(audit_config_get '.web_token')
    timeout_s=${is_audit_export_timeout:-600}
    [[ $timeout_s =~ ^[0-9]+$ && 10#$timeout_s -ge 1 ]] || timeout_s=600
    url="http://$listen:$port/api/$endpoint?format=$format&$query_range"
    [[ ! -d $output ]] || { err "导出路径不能是目录: $output"; return 1; }
    output_tmp=$(mktemp "${output}.tmp.XXXXXX") || { err "无法创建导出临时文件."; return 1; }
    if ! (_audit_local_wget -q -T "$timeout_s" --header="Authorization: Bearer $token" -O "$output_tmp" "$url"); then
        rm -f -- "$output_tmp"
        err "导出失败, 请确认审计服务正在运行."
        return 1
    fi
    if ! mv -f -- "$output_tmp" "$output"; then
        rm -f -- "$output_tmp"
        err "保存导出文件失败, 已保留原文件."
        return 1
    fi
    _green "\n审计数据已导出: $output\n"
}

audit_purge() {
    audit_require_root
    [[ -f $is_audit_config ]] || err "流量审计尚未启用."
    local days=$1
    [[ $days =~ ^[0-9]+$ && 10#$days -ge 0 && 10#$days -le 3650 ]] || err "请指定 0 到 3650 天 (0 表示清理全部历史数据): $is_core audit purge <days>"
    days=$((10#$days))
    _audit_run_python --config "$is_audit_config" --purge "$days" || err "清理审计数据失败."
    if ((days == 0)); then
        _green "\n已清空全部历史审计数据 (活动连接保留).\n"
    else
        _green "\n已删除 $days 天以前的审计数据.\n"
    fi
}

audit_disable() {
    audit_require_root
    [[ -f $is_audit_config ]] || err "流量审计尚未启用."
    audit_service_action stop quiet
    audit_service_action disable quiet
    _green "\n流量审计服务已禁用, 配置和历史数据已保留."
    msg "重新启用: $is_core audit enable\n"
}

audit_remove_service() {
    audit_service_action stop quiet
    audit_service_action disable quiet
    if [[ $is_systemd ]]; then
        rm -f "/lib/systemd/system/$is_audit_name.service"
        systemctl daemon-reload 2>/dev/null
    elif [[ $is_openrc ]]; then
        rm -f "/etc/init.d/$is_audit_name"
    fi
}

audit_uninstall() {
    audit_require_root
    local assume_yes=$1
    local parent_uninstall=$2
    local managed controller managed_secret config_tmp
    [[ -f $is_audit_config ]] || {
        [[ ! $parent_uninstall ]] && msg "\n流量审计尚未启用.\n"
        return
    }
    if [[ $assume_yes != -y && ! $parent_uninstall ]]; then
        echo -ne "是否卸载流量审计并删除全部历史数据? [y]:"
        read -r REPLY
        [[ ${REPLY,,} == y ]] || err "已取消卸载."
    fi
    IFS=$'\t' read -r managed controller managed_secret < <(
        jq -r '[(.managed_clash_api // false), (.managed_controller // ""), (.collector_secret // "")] | @tsv' \
            "$is_audit_config" 2>/dev/null
    )
    audit_remove_service
    if [[ $managed == true && -f $is_config_json ]]; then
        config_tmp=$(mktemp "$(dirname -- "$is_config_json")/.config.tmp.XXXXXX") && {
            chmod 600 "$config_tmp"
            if jq --arg controller "$controller" --arg secret "$managed_secret" '
                if .experimental.clash_api.external_controller == $controller and
                   .experimental.clash_api.secret == $secret then
                    del(.experimental.clash_api.external_controller, .experimental.clash_api.secret) |
                    if .experimental.clash_api == {} then del(.experimental.clash_api) else . end |
                    if .experimental == {} then del(.experimental) else . end
                else . end
            ' "$is_config_json" >"$config_tmp"; then
                mv -f "$config_tmp" "$is_config_json"
            else
                rm -f "$config_tmp"
            fi
        }
        [[ ! $parent_uninstall ]] && manage restart &>/dev/null
    fi
    rm -rf "$is_audit_dir" "$is_audit_data_dir"
    [[ ! $parent_uninstall ]] && _green "\n流量审计已卸载, 历史数据已删除.\n"
}

audit_main() {
    case $1 in
    enable | install)
        audit_enable "$2" "$3"
        ;;
    disable)
        audit_disable
        ;;
    uninstall | remove)
        audit_uninstall "$2"
        ;;
    start | stop | restart)
        [[ -f $is_audit_config ]] || err "流量审计尚未启用."
        audit_service_action "$1"
        ;;
    status | s)
        audit_status
        ;;
    url)
        audit_url
        ;;
    token)
        audit_token
        ;;
    set)
        audit_set "$2" "$3"
        ;;
    export)
        audit_export "$2" "$3" "$4"
        ;;
    report)
        audit_export "$2" "$3" "$4" usage
        ;;
    config-report)
        audit_export "$2" "$3" "$4" config
        ;;
    purge)
        audit_purge "$2"
        ;;
    h | help | --help | '')
        audit_usage
        ;;
    *)
        err "无法识别 audit 参数 ($1), 请使用: $is_core audit help"
        ;;
    esac
}
