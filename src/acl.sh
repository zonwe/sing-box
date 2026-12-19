#!/bin/bash

# 来源 IP 白名单: 只允许指定 IP/CIDR 使用代理服务.
#
# 由 sing-box 核心在握手/认证之后执行的路由规则无法阻止未认证流量, 因此白名单
# 必须落在系统防火墙上: 本模块自建独立表(SINGBOX_ACL)或独立链(SB_ACL), 只对自己
# 保护的端口下 drop, 绝不修改用户既有规则, 也绝不执行 flush ruleset.

acl_table=nftables_singbox_acl
acl_chain=SB_ACL
acl_service=sing-box-acl
acl_comment='singbox-acl'
acl_rollback_delay=300
acl_ipset_v4=sb_acl_v4
acl_ipset_v6=sb_acl_v6

# 根据 is_core_dir 计算状态与规则文件路径, 避免 standalone 入口冻结为 /acl.
acl_init_paths() {
    [[ $is_core_dir ]] || return 0
    acl_state_dir=$is_core_dir/acl
    acl_state=$acl_state_dir/config.json
    acl_rules=$acl_state_dir/rules.nft
    acl_lock_file=$acl_state_dir/.lock
    acl_rollback_file_path=$acl_state_dir/rollback
}
acl_init_paths

acl_init_caddy() {
    local caddy_service= tmp_https_port=
    is_https_port=${is_https_port:-443}
    is_http_port=${is_http_port:-80}
    if [[ $is_systemd ]]; then
        if [[ -f /etc/systemd/system/caddy.service || -f /lib/systemd/system/caddy.service ]] ||
            systemctl list-unit-files caddy.service &>/dev/null; then
            caddy_service=1
        fi
    elif [[ $is_openrc ]]; then
        [[ -f /etc/init.d/caddy ]] && caddy_service=1
    fi
    if [[ -f $is_caddy_bin && -d $is_caddy_dir && ( $caddy_service || -f $is_caddyfile ) ]]; then
        is_caddy=1
        if [[ -f $is_caddyfile ]]; then
            tmp_https_port=$(awk '/^[[:space:]]*https_port[[:space:]]+[0-9]+/ {print $2; exit}' "$is_caddyfile" 2>/dev/null)
            [[ $tmp_https_port =~ ^[0-9]+$ && 10#$tmp_https_port -ge 1 && 10#$tmp_https_port -le 65535 ]] && is_https_port=$((10#$tmp_https_port))
        fi
    fi
}

# 串行化状态读写与防火墙操作; 优先使用 flock, 不可用时退回带超时的 mkdir 锁.
acl_lock_run() {
    local lock_file lock_dir deadline=30 waited=0 holder_pid result
    [[ $acl_state_dir ]] || acl_init_paths
    [[ $acl_state_dir ]] || return 1
    mkdir -p "$acl_state_dir" && chmod 700 "$acl_state_dir" || return 1
    if [[ $acl_lock_held == 1 ]]; then
        "$@"
        return $?
    fi
    lock_file=${acl_lock_file:-$acl_state_dir/.lock}
    if type -P flock &>/dev/null; then
        # 兼容清理历史遗留的同名 .lock 目录(仅当无存活持有者时).
        if [[ -d $lock_file ]]; then
            holder_pid=$(cat "$lock_file/pid" 2>/dev/null)
            if [[ ! $holder_pid || ! $holder_pid =~ ^[0-9]+$ || ! -d /proc/$holder_pid ]]; then
                rm -rf "$lock_file" 2>/dev/null
            fi
        fi
        if [[ ! -d $lock_file ]]; then
            (
                exec 9>"$lock_file" || exit 1
                flock -w "$deadline" 9 || {
                    warn "等待白名单锁超时 (${deadline}s)."
                    exit 1
                }
                acl_lock_held=1
                "$@"
            )
            return $?
        fi
    fi
    lock_dir="$acl_state_dir/.lock.d"
    while ! mkdir "$lock_dir" &>/dev/null; do
        if [[ -f $lock_dir/pid ]]; then
            holder_pid=$(cat "$lock_dir/pid" 2>/dev/null)
            if [[ $holder_pid =~ ^[0-9]+$ && ! -d /proc/$holder_pid ]]; then
                rm -rf "$lock_dir" 2>/dev/null
                continue
            fi
        fi
        ((waited++))
        if ((waited >= deadline)); then
            warn "等待白名单锁超时 (${deadline}s)."
            return 1
        fi
        sleep 1
    done
    printf '%s\n' "$$" >"$lock_dir/pid" 2>/dev/null
    (
        trap 'rm -rf "$lock_dir" 2>/dev/null' EXIT INT TERM
        acl_lock_held=1
        "$@"
    )
    result=$?
    rm -rf "$lock_dir" 2>/dev/null
    return $result
}

acl_state_load() {
    local meta= line section=allow
    [[ $acl_state_dir && $acl_state_dir != /acl ]] || acl_init_paths
    acl_enabled=false
    acl_backend=auto
    acl_ignore_conflicts=false
    acl_allow=()
    acl_exclude_ports=()
    [[ -f $acl_state ]] || return 0
    # 单次 jq 读取标量、allow 与 exclude_ports, 并用 flatten 兼容历史二维数组 [[...]] 畸形状态.
    while IFS= read -r line; do
        if [[ ! $meta ]]; then
            meta=$line
            IFS=$'\t' read -r acl_enabled acl_backend acl_ignore_conflicts <<<"$meta"
            continue
        fi
        if [[ $line == $'\x1eEXCLUDE' ]]; then
            section=exclude
            continue
        fi
        [[ $line ]] || continue
        if [[ $section == exclude ]]; then
            [[ $line =~ ^[0-9]+$ ]] && ((10#$line >= 1 && 10#$line <= 65535)) && acl_exclude_ports+=("$((10#$line))")
        else
            acl_allow+=("$line")
        fi
    done < <(jq -r '
        ([
            ((.enabled // false) | tostring),
            ((.backend // "auto") | if type == "string" and length > 0 then . else "auto" end),
            ((.ignore_conflicts // false) | tostring)
        ] | @tsv),
        ((.allow // []) | flatten[] | select(type == "string") | gsub("^\\s+|\\s+$"; "") | select(length > 0)),
        "\u001eEXCLUDE",
        ((.exclude_ports // []) | flatten[] | tostring | gsub("^\\s+|\\s+$"; "") | select(test("^[0-9]+$")))
    ' "$acl_state" 2>/dev/null)
    [[ $acl_enabled == true ]] || acl_enabled=false
    [[ $acl_backend ]] || acl_backend=auto
    [[ $acl_ignore_conflicts == true ]] || acl_ignore_conflicts=false
}

_acl_state_save_locked() {
    local content tmp enabled_json=false ignore_json=false exclude_json='[]'
    [[ $acl_enabled == true ]] && enabled_json=true
    [[ $acl_ignore_conflicts == true ]] && ignore_json=true
    if ((${#acl_exclude_ports[@]} > 0)); then
        exclude_json=$(printf '%s\n' "${acl_exclude_ports[@]}" | jq -Rn '[inputs | select(test("^[0-9]+$")) | tonumber] | unique | sort') || return 1
    fi
    mkdir -p "$acl_state_dir" && chmod 700 "$acl_state_dir" || return 1
    # 通过 stdin 传入 allow 列表, 避免 jq --args 二维嵌套与 ARG_MAX 限制.
    content=$(
        if ((${#acl_allow[@]} > 0)); then
            printf '%s\n' "${acl_allow[@]}"
        fi | jq -Rn \
            --argjson enabled "$enabled_json" \
            --arg backend "${acl_backend:-auto}" \
            --argjson ignore_conflicts "$ignore_json" \
            --argjson exclude_ports "$exclude_json" '
            {
                enabled: $enabled,
                backend: $backend,
                allow: [inputs | select(length > 0)]
            }
            + (if $ignore_conflicts then {ignore_conflicts: true} else {} end)
            + (if ($exclude_ports | length) > 0 then {exclude_ports: $exclude_ports} else {} end)
        '
    ) || return 1
    tmp=$(mktemp "$acl_state_dir/.config.XXXXXX") || return 1
    chmod 600 "$tmp" || {
        rm -f "$tmp"
        return 1
    }
    printf '%s\n' "$content" >"$tmp" || {
        rm -f "$tmp"
        return 1
    }
    mv -f "$tmp" "$acl_state"
}

acl_state_save() {
    [[ $acl_state_dir ]] || acl_init_paths
    acl_lock_run _acl_state_save_locked
}

acl_require_root() {
    [[ $EUID != 0 ]] && err "此操作需要 root 权限."
}

acl_trim() {
    local value=$1
    value=${value//$'\r'/}
    value=${value#"${value%%[![:space:]]*}"}
    value=${value%"${value##*[![:space:]]}"}
    printf '%s' "$value"
}

# ipv4 | ipv6 | none | invalid (纯 Bash, 0 fork)
_acl_addr_family_into() {
    local value=$1 out_var=$2 addr prefix part i left right count=0 max_groups=8
    local -a groups=()
    if [[ ! $value ]]; then
        printf -v "$out_var" '%s' none
        return
    fi
    if [[ $value =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(/([0-9]{1,2}))?$ ]]; then
        prefix=${BASH_REMATCH[6]}
        for i in 1 2 3 4; do
            part=${BASH_REMATCH[$i]}
            # 使用 10# 防止 08/09 触发八进制算术报错, 同时拒绝多位前导零.
            if [[ $part == 0?* ]] || ((10#$part > 255)); then
                printf -v "$out_var" '%s' invalid
                return
            fi
        done
        if [[ $prefix ]] && ((10#$prefix < 0 || 10#$prefix > 32)); then
            printf -v "$out_var" '%s' invalid
            return
        fi
        printf -v "$out_var" '%s' ipv4
        return
    fi
    if [[ $value == *:* && $value =~ ^([0-9a-fA-F:.]+)(/([0-9]{1,3}))?$ ]]; then
        addr=${BASH_REMATCH[1]}
        prefix=${BASH_REMATCH[3]}
        if [[ $prefix ]] && ((10#$prefix < 0 || 10#$prefix > 128)); then
            printf -v "$out_var" '%s' invalid
            return
        fi
        # 拒绝 :::、单冒号开头/结尾以及多个 ::.
        if [[ $addr == *:::* ]] ||
            [[ $addr == :* && $addr != ::* ]] ||
            [[ $addr == *: && $addr != *:: ]]; then
            printf -v "$out_var" '%s' invalid
            return
        fi
        # 支持 IPv4 映射尾部 (如 ::ffff:192.0.2.1、::192.0.2.1), 占 2 个 16-bit 组.
        if [[ $addr == *.* ]]; then
            if [[ $addr =~ ^([0-9a-fA-F:]+):([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
                for i in 2 3 4 5; do
                    part=${BASH_REMATCH[$i]}
                    if [[ $part == 0?* ]] || ((10#$part > 255)); then
                        printf -v "$out_var" '%s' invalid
                        return
                    fi
                done
                addr=${BASH_REMATCH[1]}
                # 若原地址为 ::192.0.2.1 或 2001:db8::192.0.2.1, 补回被分隔符吃掉的冒号.
                [[ $addr == *: ]] && addr="${addr}:"
                max_groups=6
            else
                printf -v "$out_var" '%s' invalid
                return
            fi
        fi
        if [[ $addr == *::* ]]; then
            left=${addr%%::*}
            right=${addr#*::}
            [[ $right == *::* ]] && {
                printf -v "$out_var" '%s' invalid
                return
            }
            if [[ $left ]]; then
                IFS=: read -r -a groups <<<"$left"
                for part in "${groups[@]}"; do
                    [[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || {
                        printf -v "$out_var" '%s' invalid
                        return
                    }
                    ((count++))
                done
            fi
            if [[ $right ]]; then
                IFS=: read -r -a groups <<<"$right"
                for part in "${groups[@]}"; do
                    [[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || {
                        printf -v "$out_var" '%s' invalid
                        return
                    }
                    ((count++))
                done
            fi
            ((count < max_groups)) && {
                printf -v "$out_var" '%s' ipv6
                return
            }
            printf -v "$out_var" '%s' invalid
            return
        fi
        IFS=: read -r -a groups <<<"$addr"
        for part in "${groups[@]}"; do
            [[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || {
                printf -v "$out_var" '%s' invalid
                return
            }
            ((count++))
        done
        ((count == max_groups)) && {
            printf -v "$out_var" '%s' ipv6
            return
        }
    fi
    printf -v "$out_var" '%s' invalid
}

acl_addr_family() {
    local family
    _acl_addr_family_into "$1" family
    printf '%s\n' "$family"
}

acl_validate_cidr() {
    local value=$1 family
    _acl_addr_family_into "$value" family
    case $family in
    ipv4 | ipv6)
        return 0
        ;;
    *)
        err "($value) 不是有效的 IP 或 CIDR, 例如: 203.0.113.7 或 198.51.100.0/24"
        ;;
    esac
}

acl_index_of() {
    local value=$1 i=0
    for i in ${!acl_allow[@]}; do
        [[ ${acl_allow[$i]} == "$value" ]] && {
            echo "$i"
            return 0
        }
    done
    return 1
}

acl_add_entry() {
    local value
    value=$(acl_trim "$1")
    [[ $value ]] || err "请指定 IP 或 CIDR, 例如: $is_core acl add 203.0.113.7"
    acl_validate_cidr "$value"
    acl_index_of "$value" &>/dev/null && {
        msg "\n($value) 已在白名单中.\n"
        return
    }
    acl_allow+=("$value")
    msg "\n已加入白名单: $(_green "$value")"
}

acl_del_entry() {
    local value index
    value=$(acl_trim "$1")
    [[ $value ]] || err "请指定需要移除的 IP 或 CIDR."
    index=$(acl_index_of "$value") || err "白名单中不存在 ($value)."
    unset 'acl_allow[index]'
    acl_allow=("${acl_allow[@]}")
    msg "\n已从白名单移除: $(_yellow "$value")"
}

acl_validate_port() {
    local port=$1
    [[ $port =~ ^[0-9]+$ ]] && ((10#$port >= 1 && 10#$port <= 65535))
}

acl_exclude_port() {
    local value port existing
    value=$(acl_trim "$1")
    acl_validate_port "$value" || err "请指定有效的端口号 (1-65535), 例如: $is_core acl exclude 443"
    port=$((10#$value))
    for existing in "${acl_exclude_ports[@]}"; do
        if [[ $existing == "$port" ]]; then
            msg "\n端口 ($port) 已在排除列表中.\n"
            return 0
        fi
    done
    acl_exclude_ports+=("$port")
    msg "\n已排除端口 (不受白名单限制): $(_green "$port")"
}

acl_unexclude_port() {
    local value port i found=0
    value=$(acl_trim "$1")
    acl_validate_port "$value" || err "请指定有效的端口号 (1-65535), 例如: $is_core acl unexclude 443"
    port=$((10#$value))
    for i in "${!acl_exclude_ports[@]}"; do
        if [[ ${acl_exclude_ports[$i]} == "$port" ]]; then
            unset 'acl_exclude_ports[i]'
            found=1
            break
        fi
    done
    [[ $found == 1 ]] || err "排除列表中不存在端口 ($port)."
    acl_exclude_ports=("${acl_exclude_ports[@]}")
    msg "\n已取消排除端口: $(_yellow "$port")"
}

acl_nft_usable() {
    type -P nft &>/dev/null || return 1
    [[ $EUID != 0 ]] && return 0
    nft list tables &>/dev/null
}

acl_iptables_bin() {
    local ipver=$1 kind=${2:-base} legacy plain
    if [[ $ipver == 4 ]]; then
        [[ $kind == restore ]] && { legacy=iptables-legacy-restore; plain=iptables-restore; } || { legacy=iptables-legacy; plain=iptables; }
    else
        [[ $kind == restore ]] && { legacy=ip6tables-legacy-restore; plain=ip6tables-restore; } || { legacy=ip6tables-legacy; plain=ip6tables; }
    fi
    if [[ $acl_backend == iptables-legacy ]] && command -v "$legacy" &>/dev/null; then
        echo "$legacy"
        return 0
    fi
    if command -v "$plain" &>/dev/null; then
        echo "$plain"
        return 0
    fi
    if command -v "$legacy" &>/dev/null; then
        echo "$legacy"
        return 0
    fi
    return 1
}

acl_ipv6_usable() {
    local tool6 disable_flag=/proc/sys/net/ipv6/conf/all/disable_ipv6
    tool6=$(acl_iptables_bin 6 base) || return 1
    acl_iptables_bin 6 restore &>/dev/null || return 1
    if [[ -r $disable_flag ]] && [[ $(cat "$disable_flag" 2>/dev/null) == 1 ]]; then
        return 1
    fi
    [[ $tool6 ]]
}

acl_ipset_usable() {
    command -v ipset &>/dev/null || return 1
    ipset list -n &>/dev/null
}

# 返回当前生效的防火墙后端: nft | iptables-legacy | none
acl_backend_detect() {
    local has_ipt=0
    if (command -v iptables-legacy &>/dev/null && command -v iptables-legacy-restore &>/dev/null) ||
        (command -v iptables &>/dev/null && command -v iptables-restore &>/dev/null); then
        has_ipt=1
    fi
    if [[ $acl_backend != auto ]]; then
        case $acl_backend in
        nft)
            acl_nft_usable && {
                echo nft
                return
            }
            ;;
        iptables-legacy)
            if [[ $has_ipt == 1 ]]; then
                echo iptables-legacy
                return
            fi
            ;;
        esac
        err "找不到或无法使用已配置的防火墙后端: $acl_backend"
    fi
    if acl_nft_usable; then
        # 同时存在 iptables-nft 时 nft 依然可用, 两者都写入 nf_tables.
        echo nft
        return
    fi
    if [[ $has_ipt == 1 ]]; then
        echo iptables-legacy
        return
    fi
    echo none
}

acl_backend_label() {
    case $1 in
    nft) echo "nftables (独立表 inet $acl_table)" ;;
    iptables-legacy) echo "iptables (独立链 $acl_chain)" ;;
    *) echo "未检测到 nft 或 iptables" ;;
    esac
}

acl_frontend_detect() {
    acl_frontend=
    if type -P firewall-cmd &>/dev/null && [[ $(LC_ALL=C firewall-cmd --state 2>/dev/null) == running ]]; then
        acl_frontend=firewalld
        return
    fi
    if type -P ufw &>/dev/null && [[ $(LC_ALL=C ufw status 2>/dev/null | head -n1) =~ ^Status:[[:space:]]*active([[:space:]]|$) ]]; then
        acl_frontend=ufw
        return
    fi
}

acl_check_conflicts() {
    local assume_yes=$1 backend=$2 hook
    acl_frontend_detect
    case $acl_frontend in
    firewalld | ufw)
        if [[ $assume_yes ]]; then
            warn "检测到 $acl_frontend 正在管理系统防火墙, 仍按你的要求继续; 该前端重载防火墙时可能覆盖本模块规则."
            return 0
        fi
        warn "检测到 $acl_frontend 正在管理系统防火墙."
        msg "为避免两套规则互相覆盖, 本脚本不自动写入防火墙规则."
        msg "$acl_frontend 会声明对 netfilter 规则的独占管理权, 使用其他工具写入可能被其重载时清除."
        msg "\n请手工放行你的客户端 IP/CIDR, 然后使用其他方式限制访问:"
        if [[ $acl_frontend == firewalld ]]; then
            msg "\n  firewall-cmd --permanent --zone=public --add-rich-rule='rule family=\"ipv4\" priority=\"-10\" source address=\"203.0.113.7\" port port=\"443\" protocol=\"tcp\" accept'"
            msg "  firewall-cmd --permanent --zone=public --add-rich-rule='rule family=\"ipv4\" priority=\"10\" port port=\"443\" protocol=\"tcp\" drop'"
            msg "  firewall-cmd --reload\n"
        else
            msg "\n  ufw allow from 203.0.113.7 to any port 443 proto tcp"
            msg "  ufw deny 443/tcp\n"
        fi
        err "已取消, 未写入任何防火墙规则; 强制继续: $is_core acl on --yes"
        ;;
    esac
    [[ $backend == nft ]] || return 0
    # 其他工具在 input hook 上的 drop 策略会让本模块的 accept 失效 (accept 不是最终裁决).
    hook=$(nft -a list chains 2>/dev/null | awk -v own="inet $acl_table" '
        /^table / { tbl = $2 " " $3 }
        tbl != own && /hook input/ && /policy drop/ { print "drop"; exit }
    ')
    [[ $hook == drop ]] && {
        [[ $assume_yes ]] && {
            warn "存在 policy drop 的 input 链, 白名单客户端可能仍被其他防火墙规则拒绝."
            return 0
        }
        warn "检测到其他防火墙表存在 policy drop 的 input 链."
        msg "本模块的 accept 不是最终裁决, 白名单客户端仍可能被那些规则丢弃."
        msg "如你已在该表中放行代理端口, 执行 --yes 后会记住该选择, 后续自动同步不再拦截."
        err "请先调整或停用该系统防火墙; 了解风险后强制继续: $is_core acl on --yes (或 $is_core acl sync --yes)"
    }
    return 0
}

# 从 Caddy 单站点配置文件提取顶层 <host>:<port> 监听端口 (跳过 HTTP-01 端口).
acl_collect_caddy_site_ports() {
    local conf_dir=$1 http_port=${is_http_port:-80} conf_file line header token port
    [[ $conf_dir && -d $conf_dir ]] || return 0
    for conf_file in "$conf_dir"/*.conf; do
        [[ -f $conf_file ]] || continue
        while IFS= read -r line; do
            line=${line//$'\r'/}
            # 仅解析顶层站点块头(非缩进、非注释、以 { 结尾), 避免误抓 reverse_proxy 回环端口.
            [[ $line == [[:space:]]* || $line == \#* || ! $line ]] && continue
            header=${line%%#*}
            header=${header%"${header##*[![:space:]]}"}
            [[ $header == *\{ ]] || continue
            header=${header%\{}
            header=${header//,/ }
            for token in $header; do
                [[ ${token,,} == http://* ]] && continue
                token=${token#https://}
                token=${token#HTTPS://}
                if [[ $token =~ :([0-9]{1,5})$ ]]; then
                    port=$((10#${BASH_REMATCH[1]}))
                    if ((port >= 1 && port <= 65535 && port != http_port)); then
                        acl_ports+=("$port")
                    fi
                fi
            done
        done <"$conf_file"
    done
}

# 解析出需要保护的端口, 结果放入 acl_ports
acl_collect_ports() {
    acl_ports=()
    acl_ports_skipped=()
    acl_ports_excluded=()
    local -a json_files=() filtered_ports=()
    local -A excluded_map=()
    local file type listen port raw_rows= file_rows= jq_filter excl
    for file in "$is_conf_dir"/*.json; do
        [[ -f $file ]] && json_files+=("$file")
    done
    if ((${#json_files[@]} > 0)); then
        # 用 "-" 占位空字段, 防止 Bash IFS=$'\t' read 折叠前导/连续 Tab 导致列错位.
        jq_filter='
            .inbounds[]? |
            [
                ((.type // "") | tostring | if length > 0 then . else "-" end),
                ((.listen_port // "") | tostring | if length > 0 then . else "-" end),
                ((.listen // "") | tostring | if length > 0 then . else "-" end)
            ] | @tsv
        '
        # 优先单次 jq 扫描全部配置文件; 若个别 JSON 损坏则回退逐文件容错, 避免漏掉后续有效端口.
        if ! raw_rows=$(jq -r "$jq_filter" "${json_files[@]}" 2>/dev/null); then
            raw_rows=
            for file in "${json_files[@]}"; do
                if file_rows=$(jq -r "$jq_filter" "$file" 2>/dev/null); then
                    [[ $file_rows ]] && raw_rows+="${file_rows}"$'\n'
                fi
            done
        fi
        while IFS=$'\t' read -r type port listen; do
            [[ $port =~ ^[0-9]+$ ]] || continue
            port=$((10#$port))
            ((port >= 1 && port <= 65535)) || continue
            case $type in
            tun | redirect | tproxy) continue ;;
            esac
            if [[ $listen == 127.* || $listen == localhost || $listen == ::1 || $listen == ::ffff:127.* ]]; then
                # 这类入站只接受本机(通常是 Caddy)连接, 在它上面套来源白名单是无效且有害的.
                acl_ports_skipped+=("$port")
                continue
            fi
            acl_ports+=("$port")
        done <<<"$raw_rows"
    fi
    # Caddy 前置的配置由 Caddy 监听公开端口, 保护这些端口(含单站点自定义端口)才有意义.
    # HTTP 端口必须保持开放, 否则 Let's Encrypt 的 HTTP-01 校验无法完成, 证书续签会失败.
    if [[ $is_caddy ]]; then
        if [[ $is_https_port =~ ^[0-9]+$ ]] && ((10#$is_https_port >= 1 && 10#$is_https_port <= 65535)); then
            acl_ports+=("$((10#$is_https_port))")
        fi
        acl_collect_caddy_site_ports "$is_caddy_conf"
    fi
    [[ ${#acl_ports[@]} -eq 0 ]] || IFS=$'\n' readarray -t acl_ports <<<"$(printf '%s\n' "${acl_ports[@]}" | sort -n -u)"
    [[ ${#acl_ports_skipped[@]} -eq 0 ]] || IFS=$'\n' readarray -t acl_ports_skipped <<<"$(printf '%s\n' "${acl_ports_skipped[@]}" | sort -n -u)"
    if ((${#acl_exclude_ports[@]} > 0 && ${#acl_ports[@]} > 0)); then
        for excl in "${acl_exclude_ports[@]}"; do
            [[ $excl =~ ^[0-9]+$ ]] && excluded_map["$((10#$excl))"]=1
        done
        for port in "${acl_ports[@]}"; do
            if [[ ${excluded_map["$port"]} ]]; then
                acl_ports_excluded+=("$port")
            else
                filtered_ports+=("$port")
            fi
        done
        acl_ports=("${filtered_ports[@]}")
    fi
    return 0
}

acl_ports_ok() {
    [[ ${#acl_ports[@]} -gt 0 ]] || err "没有找到需要保护的监听端口; 请先添加至少一个配置: $is_core add"
    [[ ${#acl_allow[@]} -gt 0 ]] || err "白名单为空, 请先添加 allow 条目: $is_core acl add <ip | cidr>"
}

acl_print_ports() {
    msg "保护端口: $(_green "${acl_ports[*]}") (TCP + UDP)"
    [[ ${#acl_ports_excluded[@]} -gt 0 ]] && msg "排除端口: ${acl_ports_excluded[*]} (已通过 exclude 放行)"
    [[ ${#acl_ports_skipped[@]} -gt 0 ]] && {
        msg "跳过端口: ${acl_ports_skipped[*]} (监听在回环地址, 由 Caddy 前置)"
        [[ $is_caddy && $is_https_port ]] && msg "已包含 Caddy HTTPS 端口: $(_green "$is_https_port")"
        msg "\e[41m注意\e[0m: ${is_http_port:-80} 端口保持对全网开放, 否则 ACME 的 HTTP-01 校验会失败, 证书无法续签."
    }
}

acl_join_ports() {
    local IFS=,
    echo "$*"
}

# 按 iptables multiport 上限(15 个端口)切片, 结果放入 acl_tmp_port_chunks (0 fork).
acl_port_chunks() {
    local i total=${#acl_ports[@]} chunk IFS=,
    acl_tmp_port_chunks=()
    for ((i = 0; i < total; i += 15)); do
        chunk="${acl_ports[*]:i:15}"
        [[ $chunk ]] && acl_tmp_port_chunks+=("$chunk")
    done
}

# 生成 nftables 规则文件内容 (使用命名集合 + flags interval + auto-merge)
acl_render_nft() {
    local cidr family ports list4 list6
    local -a allow4=() allow6=()
    local -A seen4=() seen6=()
    ports=$(acl_join_ports "${acl_ports[@]}")
    for cidr in "${acl_allow[@]}"; do
        _acl_addr_family_into "$cidr" family
        case $family in
        ipv4)
            [[ ${seen4["$cidr"]} ]] && continue
            seen4["$cidr"]=1
            allow4+=("$cidr")
            ;;
        ipv6)
            [[ ${seen6["$cidr"]} ]] && continue
            seen6["$cidr"]=1
            allow6+=("$cidr")
            ;;
        esac
    done
    ((${#allow4[@]} + ${#allow6[@]} > 0)) || {
        err "白名单中没有有效的 IPv4/IPv6 条目, 已中止生成规则."
        return 1
    }
    {
        echo "# generated by $is_core acl"
        echo "table inet $acl_table {"
        echo "    set ports {"
        echo "        type inet_service"
        echo "        elements = { $ports }"
        echo "    }"
        if ((${#allow4[@]} > 0)); then
            list4=$(acl_join_ports "${allow4[@]}")
            echo "    set allow_v4 {"
            echo "        type ipv4_addr"
            echo "        flags interval"
            echo "        auto-merge"
            echo "        elements = { $list4 }"
            echo "    }"
        fi
        if ((${#allow6[@]} > 0)); then
            list6=$(acl_join_ports "${allow6[@]}")
            echo "    set allow_v6 {"
            echo "        type ipv6_addr"
            echo "        flags interval"
            echo "        auto-merge"
            echo "        elements = { $list6 }"
            echo "    }"
        fi
        echo "    chain input {"
        echo "        type filter hook input priority filter; policy accept;"
        echo "        ct state established,related accept"
        echo "        iifname \"lo\" accept"
        if ((${#allow4[@]} > 0)); then
            echo "        tcp dport @ports ip saddr @allow_v4 accept"
            echo "        udp dport @ports ip saddr @allow_v4 accept"
        fi
        if ((${#allow6[@]} > 0)); then
            echo "        tcp dport @ports ip6 saddr @allow_v6 accept"
            echo "        udp dport @ports ip6 saddr @allow_v6 accept"
        fi
        echo "        tcp dport @ports drop"
        echo "        udp dport @ports drop"
        echo "    }"
        echo "}"
    }
}

# 生成 ipset 原子加载脚本 (临时集合 restore + swap)
acl_render_ipset() {
    local ipver=$1 set_name tmp_name inet_family cidr family maxelem=65536
    local -a entries=()
    local -A seen=()
    if [[ $ipver == 4 ]]; then
        set_name=$acl_ipset_v4
        inet_family=inet
    else
        set_name=$acl_ipset_v6
        inet_family=inet6
    fi
    tmp_name="${set_name}_tmp"
    for cidr in "${acl_allow[@]}"; do
        _acl_addr_family_into "$cidr" family
        [[ $ipver == 4 && $family != ipv4 ]] && continue
        [[ $ipver == 6 && $family != ipv6 ]] && continue
        [[ ${seen["$cidr"]} ]] && continue
        seen["$cidr"]=1
        entries+=("$cidr")
    done
    if ((${#entries[@]} * 2 > maxelem)); then
        maxelem=$((${#entries[@]} * 2))
    fi
    echo "create $set_name hash:net family $inet_family maxelem $maxelem -exist"
    echo "create $tmp_name hash:net family $inet_family maxelem $maxelem -exist"
    echo "flush $tmp_name"
    for cidr in "${entries[@]}"; do
        echo "add $tmp_name $cidr -exist"
    done
    echo "swap $tmp_name $set_name"
    echo "destroy $tmp_name"
}

# 生成 iptables/ip6tables 规则文件内容 (单栈; 第 2 参数为 1 时使用 ipset 常量规则)
acl_render_iptables() {
    local ipver=$1 use_ipset=$2 cidr family entry set_name has_entries=0
    local -A seen=()
    acl_port_chunks
    [[ $ipver == 4 ]] && set_name=$acl_ipset_v4 || set_name=$acl_ipset_v6
    {
        echo "*filter"
        echo ":$acl_chain - [0:0]"
        echo "-A $acl_chain -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        echo "-A $acl_chain -i lo -j ACCEPT"
        if [[ $use_ipset == 1 ]]; then
            for cidr in "${acl_allow[@]}"; do
                _acl_addr_family_into "$cidr" family
                if [[ ( $ipver == 4 && $family == ipv4 ) || ( $ipver == 6 && $family == ipv6 ) ]]; then
                    has_entries=1
                    break
                fi
            done
            if [[ $has_entries == 1 ]]; then
                for entry in "${acl_tmp_port_chunks[@]}"; do
                    echo "-A $acl_chain -m set --match-set $set_name src -p tcp -m multiport --dports $entry -j ACCEPT"
                    echo "-A $acl_chain -m set --match-set $set_name src -p udp -m multiport --dports $entry -j ACCEPT"
                done
            fi
        else
            for cidr in "${acl_allow[@]}"; do
                _acl_addr_family_into "$cidr" family
                [[ $ipver == 4 && $family != ipv4 ]] && continue
                [[ $ipver == 6 && $family != ipv6 ]] && continue
                [[ ${seen["$cidr"]} ]] && continue
                seen["$cidr"]=1
                # multiport 上限 15 个端口, 已在循环外通过纯 Bash 切片完成.
                for entry in "${acl_tmp_port_chunks[@]}"; do
                    echo "-A $acl_chain -s $cidr -p tcp -m multiport --dports $entry -j ACCEPT"
                    echo "-A $acl_chain -s $cidr -p udp -m multiport --dports $entry -j ACCEPT"
                done
            done
        fi
        for entry in "${acl_tmp_port_chunks[@]}"; do
            echo "-A $acl_chain -p tcp -m multiport --dports $entry -j DROP"
            echo "-A $acl_chain -p udp -m multiport --dports $entry -j DROP"
        done
        echo "-A $acl_chain -j RETURN"
        echo "COMMIT"
    }
}

acl_write_rules() {
    local content=$1 tmp
    tmp=$(mktemp "$acl_state_dir/.rules.XXXXXX") || return 1
    chmod 600 "$tmp" || {
        rm -f "$tmp"
        return 1
    }
    printf '%s\n' "$content" >"$tmp" || {
        rm -f "$tmp"
        return 1
    }
    mv -f "$tmp" "$acl_rules"
}

acl_nft_apply() {
    local content check_err
    content=$(acl_render_nft) || return 1
    # 先做语法校验, 避免把半成品规则送进内核, 失败时保留错误输出便于排障.
    if ! check_err=$(printf '%s\n' "$content" | nft -c -f - 2>&1); then
        err "生成的 nftables 规则未通过语法校验, 未改动防火墙.${check_err:+ ($check_err)}"
        return 1
    fi
    acl_write_rules "$content" || return 1
    # 独立表整体重建: 不存在则新增, 存在则删除后重建, 单次事务原子生效.
    {
        nft list table inet "$acl_table" &>/dev/null && echo "delete table inet $acl_table"
        cat "$acl_rules"
    } | nft -f - || {
        err "写入 nftables 规则失败, 请检查 nft 是否可用."
        return 1
    }
}

acl_nft_remove() {
    local del_err
    nft list table inet "$acl_table" &>/dev/null || return 0
    if ! del_err=$(nft delete table inet "$acl_table" 2>&1); then
        nft list table inet "$acl_table" &>/dev/null || return 0
        warn "移除 nftables 表 ($acl_table) 失败.${del_err:+ ($del_err)}"
        return 1
    fi
}

acl_iptables_chain_ok() {
    local exit_code
    "$1" -w -C "$acl_chain" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT &>/dev/null
    exit_code=$?
    # 退出码 1 表示链/规则不存在; 2 表示参数错误, 必须中止而不是当作"不存在".
    [[ $exit_code == 0 || $exit_code == 1 ]] || err "$1 无法检查规则链 (退出码 $exit_code), 未改动防火墙."
}

acl_iptables_apply() {
    local ipver=$1 tool restore_tool content tmp use_ipset=0 ipset_script
    tool=$(acl_iptables_bin "$ipver" base) || {
        err "找不到 IPv${ipver} iptables 工具."
        return 1
    }
    restore_tool=$(acl_iptables_bin "$ipver" restore) || {
        err "找不到 IPv${ipver} iptables-restore 工具."
        return 1
    }
    if acl_ipset_usable; then
        ipset_script=$(acl_render_ipset "$ipver")
        if printf '%s\n' "$ipset_script" | ipset restore -! &>/dev/null; then
            use_ipset=1
        fi
    fi
    "$tool" -w -N "$acl_chain" &>/dev/null
    acl_iptables_chain_ok "$tool"
    content=$(acl_render_iptables "$ipver" "$use_ipset") || return 1
    tmp=$(mktemp "$acl_state_dir/.iptables.XXXXXX") || return 1
    chmod 600 "$tmp" || {
        rm -f "$tmp"
        return 1
    }
    printf '%s\n' "$content" >"$tmp" || {
        rm -f "$tmp"
        return 1
    }
    # -n 只重建声明的链, 不动 INPUT 和其他链; 若内核缺 xt_set 则平滑回退直写规则.
    if ! "$restore_tool" -w -n <"$tmp" 2>/dev/null; then
        if [[ $use_ipset == 1 ]]; then
            content=$(acl_render_iptables "$ipver" 0) || {
                rm -f "$tmp"
                return 1
            }
            printf '%s\n' "$content" >"$tmp" || {
                rm -f "$tmp"
                return 1
            }
            "$restore_tool" -w -n <"$tmp" || {
                rm -f "$tmp"
                err "写入 $tool 规则失败."
                return 1
            }
        else
            rm -f "$tmp"
            err "写入 $tool 规则失败."
            return 1
        fi
    fi
    rm -f "$tmp"
    acl_iptables_jump "$tool"
}

acl_iptables_jump_indices() {
    local tool=$1 line idx=0
    acl_tmp_jump_indices=()
    while IFS= read -r line; do
        [[ $line == "-A INPUT "* ]] || continue
        ((idx++))
        if [[ $line =~ [[:space:]]-j[[:space:]]+${acl_chain}([[:space:]]|$) ]]; then
            acl_tmp_jump_indices+=("$idx")
        fi
    done < <("$tool" -w -S INPUT 2>/dev/null)
}

acl_iptables_jump() {
    local tool=$1 i old_idx
    acl_iptables_jump_indices "$tool"
    # INPUT 第 1 条已是且仅此 1 条跳转时跳过, 避免无谓修改和绕过窗口.
    if ((${#acl_tmp_jump_indices[@]} == 1 && acl_tmp_jump_indices[0] == 1)); then
        return 0
    fi
    # 先在首位插入新跳转(优先附带 xt_comment, 不可用时回退无 comment), 再倒序删旧引用, 消除绕过窗口.
    if ! "$tool" -w -m comment --help &>/dev/null ||
        ! "$tool" -w -I INPUT 1 -m comment --comment "$acl_comment" -j "$acl_chain" &>/dev/null; then
        "$tool" -w -I INPUT 1 -j "$acl_chain" || err "无法把 $acl_chain 插入 INPUT 链."
    fi
    for ((i = ${#acl_tmp_jump_indices[@]} - 1; i >= 0; i--)); do
        old_idx=${acl_tmp_jump_indices[$i]}
        "$tool" -w -D INPUT $((old_idx + 1)) &>/dev/null
    done
}

acl_iptables_remove() {
    local tool i
    for tool in iptables iptables-legacy ip6tables ip6tables-legacy; do
        command -v "$tool" &>/dev/null || continue
        acl_iptables_jump_indices "$tool"
        for ((i = ${#acl_tmp_jump_indices[@]} - 1; i >= 0; i--)); do
            "$tool" -w -D INPUT "${acl_tmp_jump_indices[$i]}" &>/dev/null
        done
        # 必须显式指定链名: 不带参数的 -F/-X 会清空整个表/删除所有自定义链.
        "$tool" -w -F "$acl_chain" &>/dev/null
        "$tool" -w -X "$acl_chain" &>/dev/null
    done
    if command -v ipset &>/dev/null; then
        ipset destroy "$acl_ipset_v4" &>/dev/null
        ipset destroy "${acl_ipset_v4}_tmp" &>/dev/null
        ipset destroy "$acl_ipset_v6" &>/dev/null
        ipset destroy "${acl_ipset_v6}_tmp" &>/dev/null
    fi
    return 0
}

_acl_apply_loaded() {
    local backend assume_yes=$1 effective_yes=
    acl_collect_ports
    acl_ports_ok || return 1
    backend=$(acl_backend_detect) || return 1
    [[ $backend == none ]] && err "未检测到 nft 或 iptables, 无法写入防火墙规则."
    [[ $assume_yes || $acl_ignore_conflicts == true ]] && effective_yes=1
    acl_check_conflicts "$effective_yes" "$backend" || return 1
    acl_print_ports
    if [[ $backend == nft ]]; then
        acl_nft_apply || return 1
    else
        acl_iptables_apply 4 || return 1
        if acl_ipv6_usable; then
            # 子 shell 隔离 err() 的 exit 1, 确保 IPv6 任一步失败都能触发 IPv4 回滚.
            if ! (acl_iptables_apply 6); then
                warn "IPv6 规则写入失败, 正在回滚已应用的 IPv4 规则."
                acl_iptables_remove
                return 1
            fi
        else
            warn "未检测到可用 ip6tables 或系统已禁用 IPv6, 已跳过 IPv6 白名单规则."
        fi
    fi
    printf '%s\n' "$(date +%s) ${acl_ports[*]}" >"$acl_state_dir/applied.tmp" && mv -f "$acl_state_dir/applied.tmp" "$acl_state_dir/applied"
    chmod 600 "$acl_state_dir/applied" 2>/dev/null
    _green "\n白名单规则已生效: ${#acl_allow[@]} 条来源, 端口 ${acl_ports[*]}\n"
}

acl_apply_locked() {
    acl_state_load
    [[ $acl_enabled == true ]] || return 0
    _acl_apply_loaded "$1"
}

acl_apply() {
    local assume_yes=$1
    acl_require_root
    [[ $acl_state_dir ]] || acl_init_paths
    acl_lock_run acl_apply_locked "$assume_yes"
}

_acl_remove_locked() {
    local backend
    acl_backend=$(jq -r '.backend // "auto"' "$acl_state" 2>/dev/null)
    [[ $acl_backend ]] || acl_backend=auto
    backend=$(acl_backend_detect 2>/dev/null)
    if [[ $backend == nft ]] || type -P nft &>/dev/null; then
        acl_nft_remove
    fi
    acl_iptables_remove
    rm -f "$acl_state_dir/applied"
    return 0
}

acl_remove() {
    acl_require_root
    [[ $acl_state_dir ]] || acl_init_paths
    acl_lock_run _acl_remove_locked
}

acl_applied_ports() {
    [[ -f $acl_state_dir/applied ]] && cut -d' ' -f2- "$acl_state_dir/applied"
}

acl_service_install() {
    if [[ $is_systemd ]]; then
        cat >/lib/systemd/system/$acl_service.service <<EOF
[Unit]
Description=$is_core_name source IP allowlist
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service nftables.service netfilter-persistent.service
Before=network-pre.target sing-box.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash $is_sh_dir/src/acl.sh apply
ExecReload=/bin/bash $is_sh_dir/src/acl.sh apply

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload &>/dev/null
    elif [[ $is_openrc ]]; then
        cat >/etc/init.d/$acl_service <<EOF
#!/sbin/openrc-run

name="$is_core_name source IP allowlist"
description="$is_core_name source IP allowlist"
extra_started_commands="reload"

start() {
    ebegin "Applying $is_core_name allowlist"
    /bin/bash $is_sh_dir/src/acl.sh apply
    eend \$?
}

reload() {
    ebegin "Reloading $is_core_name allowlist"
    /bin/bash $is_sh_dir/src/acl.sh apply
    eend \$?
}

stop() {
    ebegin "Removing $is_core_name allowlist"
    /bin/bash $is_sh_dir/src/acl.sh flush
    eend \$?
}

depend() {
    need localmount
    after sysctl
    before net
    provide firewall
}
EOF
        chmod +x /etc/init.d/$acl_service
    fi
}

acl_service_action() {
    local action=$1
    if [[ $is_systemd ]]; then
        systemctl "$action" "$acl_service" &>/dev/null
    elif [[ $is_openrc ]]; then
        case $action in
        enable) rc-update add "$acl_service" default &>/dev/null ;;
        disable) rc-update del "$acl_service" default &>/dev/null ;;
        *) rc-service "$acl_service" "$action" &>/dev/null ;;
        esac
    else
        return 1
    fi
}

acl_service_is_active() {
    if [[ $is_systemd ]]; then
        [[ $(systemctl is-active "$acl_service" 2>/dev/null) == active ]]
    elif [[ $is_openrc ]]; then
        rc-service "$acl_service" status &>/dev/null
    else
        return 1
    fi
}

acl_service_remove() {
    acl_service_action stop quiet
    acl_service_action disable quiet
    if [[ $is_systemd ]]; then
        rm -f /lib/systemd/system/$acl_service.service
        systemctl daemon-reload &>/dev/null
    elif [[ $is_openrc ]]; then
        rm -f /etc/init.d/$acl_service
    fi
}

acl_rollback_file() {
    [[ $acl_state_dir ]] || acl_init_paths
    echo "${acl_rollback_file_path:-$acl_state_dir/rollback}"
}

acl_rollback_active() {
    [[ -f $(acl_rollback_file) ]]
}

acl_rollback_cancel() {
    local file old_pid
    file=$(acl_rollback_file)
    if [[ -f $file ]]; then
        read -r _ old_pid <"$file" 2>/dev/null
        [[ $old_pid =~ ^[0-9]+$ ]] && kill "$old_pid" &>/dev/null
        rm -f "$file"
    fi
}

# 5 分钟内未确认则自动撤销, 避免把自己锁在服务器外面.
acl_rollback_arm() {
    local file nonce timer_pid
    local -a runner=()
    file=$(acl_rollback_file)
    acl_rollback_cancel
    mkdir -p "$acl_state_dir" && chmod 700 "$acl_state_dir" || return 1
    nonce="$(date +%s)-$$-$RANDOM"
    printf '%s\n' "$nonce" >"$file" || return 1
    chmod 600 "$file"
    command -v setsid &>/dev/null && runner=(setsid)
    "${runner[@]}" bash -c '
        sleep "$1"
        if [[ -f $2 ]]; then
            read -r current_nonce _ <"$2" 2>/dev/null
            if [[ $current_nonce == "$3" ]]; then
                bash "$4/src/acl.sh" rollback &>/dev/null
                rm -f "$2"
            fi
        fi
    ' _ "$acl_rollback_delay" "$file" "$nonce" "$is_sh_dir" &>/dev/null </dev/null &
    timer_pid=$!
    if [[ ! $timer_pid =~ ^[0-9]+$ ]] || ! printf '%s %s\n' "$nonce" "$timer_pid" >"$file" 2>/dev/null; then
        rm -f "$file"
        return 1
    fi
}

# 轻量合并短时间内连续的后台同步请求, 避免批量增删触发并发风暴.
acl_sync_bg() {
    local dirty_file pid_file active_pid
    [[ $acl_state_dir ]] || acl_init_paths
    [[ -f $acl_state ]] || return 0
    [[ $(jq -r '.enabled // false' "$acl_state" 2>/dev/null) == true ]] || return 0
    dirty_file="$acl_state_dir/.sync_dirty"
    pid_file="$acl_state_dir/.sync.pid"
    : >"$dirty_file" 2>/dev/null
    if [[ -f $pid_file ]]; then
        active_pid=$(cat "$pid_file" 2>/dev/null)
        [[ $active_pid =~ ^[0-9]+$ && -d /proc/$active_pid ]] && return 0
    fi
    bash -c '
        trap "rm -f \"\$2\"" EXIT
        printf "%s\n" "$$" >"$2"
        while :; do
            if [[ -f $1 ]]; then
                rm -f "$1"
                bash "$3/src/acl.sh" apply &>/dev/null
                continue
            fi
            rm -f "$2"
            [[ -f $1 ]] || break
            printf "%s\n" "$$" >"$2"
        done
    ' _ "$dirty_file" "$pid_file" "$is_sh_dir" &>/dev/null </dev/null &
}

acl_usage() {
    msg "\n来源 IP 白名单:"
    msg "   $is_core acl on [--yes] [--no-rollback]    启用白名单 (使用当前 allow 列表)"
    msg "   $is_core acl off                           关闭白名单并移除规则"
    msg "   $is_core acl add <ip | cidr>               添加允许的来源"
    msg "   $is_core acl del <ip | cidr>               移除来源"
    msg "   $is_core acl list                          查看 allow 列表"
    msg "   $is_core acl clear                         清空 allow 列表"
    msg "   $is_core acl exclude <port>                排除指定端口 (不受白名单限制)"
    msg "   $is_core acl unexclude <port>              取消排除指定端口"
    msg "   $is_core acl status                        查看状态、后端与保护端口"
    msg "   $is_core acl sync [--yes] [--no-rollback]  按当前配置重新生成并应用规则"
    msg "   $is_core acl confirm                       取消启用时的自动回滚"
    msg "   $is_core acl backend <auto | nft | iptables-legacy>  指定防火墙后端\n"
    msg "\e[41m注意\e[0m: 白名单只放行列表中的来源; 使用 Caddy 自动 TLS 时 80 端口保持开放,"
    msg "否则 ACME 的 HTTP-01 校验会失败, 证书无法续签."
    msg "默认启用/同步后 5 分钟内未执行 $(_green "$is_core acl confirm") 会自动回滚; 可传 --no-rollback 或 --confirm 跳过.\n"
}

acl_status_show() {
    local backend frontend state ports applied
    acl_state_load
    acl_collect_ports
    backend=$(acl_backend_detect)
    acl_frontend_detect
    frontend=${acl_frontend:-无}
    if [[ $acl_enabled == true ]]; then
        state=$(_green 已启用)
    else
        state=$(_red_bg 未启用)
    fi
    msg "\n来源 IP 白名单: $state"
    msg "防火墙后端: $(acl_backend_label "$backend")"
    [[ $acl_frontend ]] && msg "系统防火墙: $(_yellow "$acl_frontend") (本模块规则可能被其重载清除)"
    if [[ ${#acl_allow[@]} -gt 0 ]]; then
        msg "允许来源: ${acl_allow[*]}"
    else
        msg "允许来源: $(_red 空) (启用前请先 $is_core acl add <ip>)"
    fi
    ports=${acl_ports[*]}
    [[ $ports ]] && msg "保护端口: $ports (TCP + UDP)"
    [[ ${#acl_exclude_ports[@]} -gt 0 ]] && msg "排除端口: ${acl_exclude_ports[*]}"
    [[ ${#acl_ports_skipped[@]} -gt 0 ]] && msg "跳过端口: ${acl_ports_skipped[*]} (监听在回环地址)"
    applied=$(acl_applied_ports)
    [[ $applied ]] && msg "最近应用: $applied"
    if [[ $is_systemd || $is_openrc ]]; then
        if acl_service_is_active; then
            msg "开机服务: $(_green "已启用 ($acl_service)")"
        else
            msg "开机服务: $(_red "未启用 ($acl_service)")"
        fi
    fi
    acl_rollback_active && warn "存在待确认的自动回滚, 请在 $acl_rollback_delay 秒内执行: $is_core acl confirm"
    if [[ $is_caddy ]]; then
        msg "\nCaddy 前置的配置只能按端口保护, 无法按域名区分; 80 端口保持开放以完成 ACME 校验."
    fi
    msg ""
}

_acl_enable_locked() {
    local assume_yes=$1 was_enabled was_ignore
    acl_state_load
    was_enabled=$acl_enabled
    was_ignore=$acl_ignore_conflicts
    [[ ${#acl_allow[@]} -gt 0 ]] || err "白名单为空, 请先添加: $is_core acl add <ip | cidr>"
    acl_enabled=true
    [[ $assume_yes ]] && acl_ignore_conflicts=true
    _acl_state_save_locked || err "保存白名单状态失败."
    # 在同一把锁内做冲突检查并写规则, 失败则在锁内恢复原状态.
    if ! _acl_apply_loaded "$assume_yes"; then
        acl_enabled=$was_enabled
        acl_ignore_conflicts=$was_ignore
        _acl_state_save_locked
        err "规则应用失败, 白名单未启用."
    fi
}

acl_enable() {
    local assume_yes=$1 no_rollback=$2
    acl_require_root
    acl_lock_run _acl_enable_locked "$assume_yes" || return 1
    acl_service_install
    acl_service_action enable quiet
    if [[ $no_rollback == 1 ]]; then
        acl_rollback_cancel
        _green "\n白名单已启用 (已跳过自动回滚).\n"
    else
        acl_rollback_arm
        _green "\n白名单已启用."
        msg "请确认代理客户端仍然可以连接."
        msg "确认无误后执行: $(_green "$is_core acl confirm") 取消自动回滚."
        msg "如已无法连接服务器, 无需操作; $acl_rollback_delay 秒后会自动回滚.\n"
    fi
}

acl_disable() {
    acl_require_root
    acl_state_load
    acl_rollback_cancel
    acl_enabled=false
    acl_state_save || err "保存白名单状态失败."
    acl_service_action stop quiet
    acl_service_action disable quiet
    acl_remove
    _green "\n白名单已关闭, 防火墙规则已移除.\n"
    msg "配置仍然保留, 重新启用: $is_core acl on\n"
}

acl_sync() {
    local assume_yes=$1 no_rollback=$2
    acl_require_root
    acl_state_load
    [[ $acl_enabled == true ]] || err "白名单尚未启用, 请先执行: $is_core acl on"
    if [[ $assume_yes && $acl_ignore_conflicts != true ]]; then
        acl_ignore_conflicts=true
        acl_state_save || err "保存白名单状态失败."
    fi
    acl_apply "$assume_yes" || return 1
    # 规则已原子生效, 避免重复 restart (OpenRC restart 会先 flush 造成绕过窗口).
    if [[ $is_systemd || $is_openrc ]] && ! acl_service_is_active; then
        acl_service_action start quiet
    fi
    if [[ $no_rollback == 1 ]]; then
        acl_rollback_cancel
        _green "\n白名单规则已同步 (已跳过自动回滚).\n"
    else
        acl_rollback_arm
        msg "确认无误后执行: $(_green "$is_core acl confirm") 取消自动回滚."
    fi
}

acl_confirm() {
    acl_require_root
    acl_rollback_active || {
        msg "\n没有待确认的自动回滚.\n"
        return
    }
    acl_rollback_cancel
    _green "\n已确认, 白名单保持启用.\n"
}

_acl_clear_locked() {
    acl_state_load
    acl_allow=()
    _acl_state_save_locked || err "保存白名单状态失败."
}

acl_clear() {
    acl_lock_run _acl_clear_locked
    acl_state_load
    if [[ $acl_enabled == true ]]; then
        warn "白名单仍处于启用状态, 但没有允许来源."
        msg "如需继续使用, 请执行: $is_core acl add <ip> && $is_core acl sync"
    fi
    _green "\n已清空白名单.\n"
}

acl_backend_set() {
    local value=$1
    case $value in
    auto | nft | iptables-legacy) ;;
    *)
        err "后端仅支持 auto | nft | iptables-legacy"
        ;;
    esac
    acl_state_load
    acl_backend=$value
    local backend
    backend=$(acl_backend_detect)
    [[ $backend == none && $value != auto ]] && err "找不到指定的后端: $value"
    acl_state_save || err "保存白名单状态失败."
    _green "\n防火墙后端已设置为: $value\n"
    msg "重新应用规则: $is_core acl sync\n"
}

acl_uninstall() {
    local parent=$1
    acl_state_load
    acl_rollback_cancel
    acl_service_remove
    acl_remove
    rm -rf "$acl_state_dir"
    [[ ! $parent ]] && {
        _green "\n白名单已卸载, 配置和规则均已移除.\n"
    }
    return 0
}

# standalone 入口: systemd/OpenRC 在开机时直接调用本脚本
if [[ ! $is_core ]]; then
    err() {
        echo -e "\e[41m错误!\e[0m $@" >&2
        exit 1
    }
    warn() {
        echo -e "\e[41m警告!\e[0m $@" >&2
    }
    _green() {
        echo -e "\e[92m$@\e[0m"
    }
    _yellow() {
        echo -e "\e[33m$@\e[0m"
    }
    _red() {
        echo -e "\e[31m$@\e[0m"
    }
    _red_bg() {
        echo -e "\e[41m$@\e[0m"
    }
    msg() {
        echo -e "$@"
    }
    acl_self_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
    is_core_dir=${is_core_dir:-/etc/sing-box}
    is_core=sing-box
    is_core_name=sing-box
    is_conf_dir=${is_conf_dir:-$is_core_dir/conf}
    is_sh_dir=${is_sh_dir:-$is_core_dir/sh}
    is_caddy_bin=${is_caddy_bin:-/usr/local/bin/caddy}
    is_caddy_dir=${is_caddy_dir:-/etc/caddy}
    is_caddyfile=${is_caddyfile:-$is_caddy_dir/Caddyfile}
    is_caddy_conf=${is_caddy_conf:-$is_caddy_dir/233boy}
    is_systemd=$(type -P systemctl)
    is_openrc=$(type -P rc-service)
    [[ $acl_self_dir != "$is_sh_dir/src" ]] && is_sh_dir=${acl_self_dir%/src}
    acl_init_paths
    acl_init_caddy
    case ${1,,} in
    apply)
        acl_apply
        ;;
    flush | remove)
        acl_remove
        ;;
    rollback)
        acl_disable &>/dev/null || acl_remove
        ;;
    *)
        err "用法: $0 [apply | flush]"
        ;;
    esac
    exit 0
fi

_acl_mutate_locked() {
    local op=$1 value=$2
    local -a prev_allow
    acl_state_load
    prev_allow=("${acl_allow[@]}")
    if [[ $op == add ]]; then
        acl_add_entry "$value"
    else
        acl_del_entry "$value"
        if [[ $acl_enabled == true && ${#acl_allow[@]} -eq 0 ]]; then
            acl_allow=("${prev_allow[@]}")
            err "白名单已启用, 不能移除最后一条允许来源; 如需关闭请执行: $is_core acl off"
        fi
    fi
    _acl_state_save_locked || err "保存白名单状态失败."
    if [[ $acl_enabled == true ]]; then
        if ! _acl_apply_loaded ""; then
            acl_allow=("${prev_allow[@]}")
            _acl_state_save_locked
            err "规则更新失败, 已保留原白名单配置; 请检查后重试: $is_core acl sync"
        fi
    fi
}

_acl_exclude_locked() {
    local op=$1 value=$2
    local -a prev_exclude
    acl_state_load
    prev_exclude=("${acl_exclude_ports[@]}")
    if [[ $op == exclude ]]; then
        acl_exclude_port "$value"
    else
        acl_unexclude_port "$value"
    fi
    _acl_state_save_locked || err "保存白名单状态失败."
    if [[ $acl_enabled == true ]]; then
        if ! _acl_apply_loaded ""; then
            acl_exclude_ports=("${prev_exclude[@]}")
            _acl_state_save_locked
            err "规则更新失败, 已保留原排除端口配置; 请检查后重试: $is_core acl sync"
        fi
    fi
}

_acl_main() {
    local action=$1 assume_yes= no_rollback= arg
    shift 2>/dev/null
    case ${action,,} in
    add)
        acl_require_root
        acl_lock_run _acl_mutate_locked add "$1"
        ;;
    del | remove)
        acl_require_root
        acl_lock_run _acl_mutate_locked del "$1"
        ;;
    exclude)
        acl_require_root
        acl_lock_run _acl_exclude_locked exclude "$1"
        ;;
    unexclude)
        acl_require_root
        acl_lock_run _acl_exclude_locked unexclude "$1"
        ;;
    list | ls)
        acl_state_load
        if [[ ${#acl_allow[@]} -gt 0 ]]; then
            msg "\n白名单 ($(_green "${#acl_allow[@]}") 条):"
            for acl_tmp_entry in "${acl_allow[@]}"; do
                msg "   $acl_tmp_entry"
            done
            msg ""
        else
            msg "\n白名单为空, 添加: $is_core acl add <ip | cidr>\n"
        fi
        unset acl_tmp_entry
        ;;
    clear)
        acl_require_root
        acl_clear
        ;;
    on | enable)
        for arg in "$@"; do
            case $arg in
            --yes) assume_yes=1 ;;
            --no-rollback | --confirm) no_rollback=1 ;;
            *) err "无法识别 acl on 参数 ($arg), 支持: --yes, --no-rollback, --confirm" ;;
            esac
        done
        acl_enable "$assume_yes" "$no_rollback"
        ;;
    off | disable)
        acl_disable
        ;;
    sync)
        for arg in "$@"; do
            case $arg in
            --yes) assume_yes=1 ;;
            --no-rollback | --confirm) no_rollback=1 ;;
            *) err "无法识别 acl sync 参数 ($arg), 支持: --yes, --no-rollback, --confirm" ;;
            esac
        done
        acl_sync "$assume_yes" "$no_rollback"
        ;;
    confirm)
        acl_confirm
        ;;
    status | s)
        acl_status_show
        ;;
    backend)
        acl_require_root
        acl_backend_set "$1"
        ;;
    uninstall | remove-all)
        acl_require_root
        acl_uninstall
        ;;
    h | help | --help | '')
        acl_usage
        ;;
    *)
        err "无法识别 acl 参数 ($action), 请使用: $is_core acl help"
        ;;
    esac
}
