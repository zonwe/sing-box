get_latest_version() {
    case $1 in
    core)
        name=$is_core_name
        url="https://api.github.com/repos/${is_core_repo}/releases/latest?v=$RANDOM"
        ;;
    sh)
        name="$is_core_name 脚本"
        url="https://api.github.com/repos/$is_sh_repo/releases/latest?v=$RANDOM"
        ;;
    caddy)
        name="Caddy"
        url="https://api.github.com/repos/$is_caddy_repo/releases/latest?v=$RANDOM"
        ;;
    esac
    latest_ver=$(_wget -qO- "$url" | grep tag_name | grep -E -o 'v[0-9]+(\.[0-9]+)+([-+][0-9A-Za-z._+-]+)?' | head -n1)
    [[ ! $latest_ver ]] && {
        err "获取 ${name} 最新版本失败."
    }
    unset name url
}
validate_archive() {
    local archive=$1 member listing
    listing=$(tar tzf "$archive") || return 1
    while IFS= read -r member; do
        case $member in
        /* | .. | ../* | */../* | */..)
            return 1
            ;;
        esac
    done <<<"$listing"
    listing=$(tar tvzf "$archive") || return 1
    # Release packages contain ordinary files/directories, never links outside the stage.
    ! grep -qE '^[lh]' <<<"$listing"
}

validate_scripts() {
    local directory=$1 file
    [[ -s $directory/sing-box.sh && -s $directory/src/init.sh && -s $directory/src/core.sh ]] || return 1
    for file in "$directory"/*.sh "$directory"/src/*.sh; do
        [[ -f $file ]] || continue
        bash -n "$file" || return 1
    done
    if [[ -d $directory/src/audit ]] && type -P python3 &>/dev/null; then
        for file in "$directory"/src/audit/*.py; do
            [[ -f $file ]] || continue
            python3 -c 'import sys; compile(open(sys.argv[1], encoding="utf-8").read(), sys.argv[1], "exec")' "$file" || return 1
        done
    fi
    chmod +x "$directory/sing-box.sh"
}

update_service_running() {
    [[ $1 ]] || return 1
    if [[ $is_systemd ]]; then
        systemctl is-active --quiet "$1"
    elif [[ $is_openrc ]]; then
        rc-service "$1" status &>/dev/null
    else
        return 1
    fi
}

update_service_restart() {
    local service=$1 attempt listen port max_attempts=5 inactive_streak=0
    if [[ $is_systemd ]]; then
        systemctl restart "$service" || return 1
    elif [[ $is_openrc ]]; then
        rc-service "$service" restart || return 1
    else
        return 1
    fi
    if [[ $service == "$is_audit_name" ]]; then
        max_attempts=${is_audit_ready_timeout:-60}
        [[ $max_attempts =~ ^[0-9]+$ && $max_attempts -ge 1 ]] || max_attempts=60
        listen=$(jq -r '.listen // empty' "$is_audit_config" 2>/dev/null)
        port=$(jq -r '.port // empty' "$is_audit_config" 2>/dev/null)
        [[ $listen && $port ]] || return 1
        listen=${listen#\[}
        listen=${listen%\]}
        case $listen in
        0.0.0.0) listen=127.0.0.1 ;;
        ::) listen="[::1]" ;;
        *:*) listen="[$listen]" ;;
        esac
    fi
    for ((attempt = 1; attempt <= max_attempts; attempt++)); do
        sleep 1
        if ! update_service_running "$service"; then
            inactive_streak=$((inactive_streak + 1))
            ((inactive_streak >= 5)) && return 1
            continue
        fi
        inactive_streak=0
        if [[ $service == "$is_audit_name" ]]; then
            (
                # 清除代理环境变量而非依赖 --no-proxy, 兼容 Alpine BusyBox wget.
                unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
                _wget -qO- -t 1 -T 2 "http://$listen:$port/api/health" 2>/dev/null
            ) | jq -e '.ok == true' &>/dev/null || continue
        fi
        return 0
    done
    return 1
}

# Stage on the destination filesystem, preserve a running service, and roll back on failure.
install_update() {
    local source=$1 target=$2 service=$3
    (
        local work old_exists=0 changed=0 running=0 result rollback_failed=0
        work=$(mktemp -d "${target%/*}/.update.XXXXXX") || exit 1
        trap '
            result=$?
            if [[ $result != 0 && $changed == 1 ]]; then
                if [[ -d $target ]]; then
                    mv -- "$target" "$work/failed" || rollback_failed=1
                fi
                if [[ $old_exists == 1 ]]; then
                    mv -f -- "$work/previous" "$target" || rollback_failed=1
                elif [[ -f $target ]]; then
                    rm -f -- "$target" || rollback_failed=1
                fi
                if [[ $running == 1 && $rollback_failed == 0 ]]; then
                    update_service_restart "$service" || printf "恢复后的服务未启动, 请检查: %s\n" "$service" >&2
                fi
            fi
            if [[ $rollback_failed == 0 ]]; then
                rm -rf -- "$work"
            else
                printf "自动恢复失败, 备份保留在: %s\n" "$work" >&2
            fi
            exit "$result"
        ' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM
        cp -a -- "$source" "$work/new" || exit 1
        update_service_running "$service" && running=1
        if [[ -e $target ]]; then
            old_exists=1
            if [[ -d $target ]]; then
                mv -- "$target" "$work/previous" || exit 1
                changed=1
            else
                cp -p -- "$target" "$work/previous" || exit 1
            fi
        fi
        mv -f -- "$work/new" "$target" || exit 1
        changed=1
        if [[ $running == 1 ]]; then
            update_service_restart "$service" || exit 1
        fi
        exit 0
    )
}

download() {
    local component=$1
    latest_ver=$2
    [[ $latest_ver ]] || get_latest_version "$component" || return 1
    (
        local tmpdir tmpfile link target staged service name checksum expected actual
        tmpdir=$(mktemp -d) || exit 1
        trap 'rm -rf -- "$tmpdir"' EXIT
        tmpfile=$tmpdir/package.tar.gz
        case $component in
        core)
            name=$is_core_name
            link="https://github.com/${is_core_repo}/releases/download/${latest_ver}/${is_core}-${latest_ver:1}-linux-${is_arch}.tar.gz"
            target=$is_core_bin
            service=$is_core
            ;;
        sh)
            name="$is_core_name 脚本"
            link="https://github.com/${is_sh_repo}/releases/download/${latest_ver}/code.tar.gz"
            target=$is_sh_dir
            service=$is_audit_name
            ;;
        caddy)
            name=Caddy
            link="https://github.com/${is_caddy_repo}/releases/download/${latest_ver}/caddy_${latest_ver:1}_linux_${is_arch}.tar.gz"
            target=$is_caddy_bin
            service=caddy
            ;;
        *)
            exit 1
            ;;
        esac
        _wget -t 5 -T 30 "$link" -O "$tmpfile" || { err "下载 ${name} 失败."; exit 1; }
        if [[ $component == sh ]]; then
            checksum=$tmpdir/checksum
            if _wget -q -t 2 -T 15 "$link.sha256" -O "$checksum"; then
                read -r expected _ <"$checksum"
                actual=$(sha256sum "$tmpfile") || exit 1
                [[ $expected =~ ^[[:xdigit:]]{64}$ && ${actual%% *} == "$expected" ]] || { err "脚本包 SHA-256 校验失败."; exit 1; }
            else
                warn "此版本未提供校验摘要, 将使用 TLS 和包结构校验."
            fi
        fi
        validate_archive "$tmpfile" || { err "下载包校验失败, 已保留原版本."; exit 1; }
        mkdir "$tmpdir/package" || exit 1
        if [[ $component == core ]]; then
            tar zxf "$tmpfile" --strip-components 1 -C "$tmpdir/package" || exit 1
            local check_err was_running=0
            staged=$tmpdir/package/$is_core
            [[ -f $staged ]] && chmod +x "$staged" && "$staged" version &>/dev/null || exit 1
            if [[ $is_force_update != 1 ]]; then
                if ! check_err=$("$staged" check -c "$is_config_json" -C "$is_conf_dir" 2>&1); then
                    err "新核心不接受当前配置, 已保留原版本.${check_err:+ ($check_err)}\n若因跨大版本配置格式变化导致无法升级, 可执行: $is_core update core $latest_ver --force"
                    exit 1
                fi
            fi
        else
            tar zxf "$tmpfile" -C "$tmpdir/package" || exit 1
            if [[ $component == sh ]]; then
                staged=$tmpdir/package
                validate_scripts "$staged" || { err "脚本包校验失败, 已保留原版本."; exit 1; }
            else
                local validate_err
                staged=$tmpdir/package/caddy
                [[ -f $staged ]] && chmod +x "$staged" && "$staged" version &>/dev/null || exit 1
                if [[ -f $is_caddyfile ]] && ! validate_err=$("$staged" validate --config "$is_caddyfile" --adapter caddyfile 2>&1); then
                    err "新版本 Caddy 不接受当前配置, 已保留原版本.${validate_err:+ ($validate_err)}"
                    exit 1
                fi
            fi
        fi
        if [[ $component == core && $is_force_update == 1 ]]; then
            update_service_running "$service" && was_running=1
            install_update "$staged" "$target" "" || { err "更新失败, 已尝试恢复原版本, 请检查服务状态."; exit 1; }
            if [[ $was_running == 1 ]]; then
                update_service_restart "$service" || warn "核心已强制更新, 但服务未能使用旧配置启动; 请立即执行: $is_core fix-all && $is_core restart"
            fi
        else
            install_update "$staged" "$target" "$service" || { err "更新失败, 已尝试恢复原版本, 请检查服务状态."; exit 1; }
        fi
    )
}
