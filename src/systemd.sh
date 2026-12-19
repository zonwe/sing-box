# detect init system
[[ $is_systemd ]] || is_systemd=$(type -P systemctl)
[[ $is_openrc ]] || is_openrc=$(type -P rc-service)

# 检测是否运行在容器环境 (支持 is_systemd_container=1/0 覆盖).
_systemd_is_container() {
    case ${is_systemd_container:-} in
    1) return 0 ;;
    0) return 1 ;;
    esac
    if type -P systemd-detect-virt &>/dev/null && systemd-detect-virt --container &>/dev/null; then
        return 0
    fi
    if [[ -f /.dockerenv || -f /run/.containerenv ]]; then
        return 0
    fi
    if [[ -r /proc/1/environ ]] && grep -qa 'container=' /proc/1/environ 2>/dev/null; then
        return 0
    fi
    return 1
}

# 读取主机总内存 (MiB), 不可读时回退中配 2048 MiB.
_systemd_mem_mb() {
    local meminfo=${is_meminfo_file:-/proc/meminfo} mem_kb
    if [[ -r $meminfo ]]; then
        mem_kb=$(awk '/^MemTotal:[[:space:]]+[0-9]+/ {print $2; exit}' "$meminfo" 2>/dev/null)
        if [[ $mem_kb =~ ^[0-9]+$ && $mem_kb -gt 0 ]]; then
            echo $((mem_kb / 1024))
            return 0
        fi
    fi
    echo 2048
}

# 读取 systemd 主版本号 (默认按 >=229 处理).
_systemd_major_version() {
    local line ver
    line=$(systemctl --version 2>/dev/null | head -n1)
    ver=$(awk '{print $2}' <<<"$line")
    if [[ $ver =~ ^([0-9]+) ]]; then
        echo "$((10#${BASH_REMATCH[1]}))"
    else
        echo 229
    fi
}

# 首次安装时按主机内存生成分层 Go 运行时环境变量文件, 绝不覆盖用户已有配置.
_systemd_write_go_env() {
    local service=$1 env_file=$2 mem_mb=$3 mem_limit gogc dir tmp
    [[ -f $env_file ]] && return 0
    dir=$(dirname -- "$env_file")
    mkdir -p "$dir" 2>/dev/null || return 0
    case $service in
    caddy)
        if ((mem_mb <= 1024)); then
            mem_limit=128MiB
            gogc=60
        elif ((mem_mb <= 4096)); then
            mem_limit=256MiB
            gogc=100
        else
            mem_limit=512MiB
            gogc=150
        fi
        ;;
    *)
        if ((mem_mb <= 640)); then
            mem_limit=256MiB
            gogc=60
        elif ((mem_mb <= 1024)); then
            mem_limit=512MiB
            gogc=80
        elif ((mem_mb <= 2048)); then
            mem_limit=1200MiB
            gogc=100
        elif ((mem_mb <= 4096)); then
            mem_limit=2400MiB
            gogc=100
        else
            mem_limit="$((mem_mb * 60 / 100))MiB"
            gogc=200
        fi
        ;;
    esac
    tmp=$(mktemp "$dir/.env.XXXXXX" 2>/dev/null) || return 0
    chmod 644 "$tmp" 2>/dev/null
    cat >"$tmp" <<EOF
# 按主机内存 (${mem_mb} MiB) 生成的 Go 运行时默认参数, 可按需调整且升级不会覆盖.
GOMEMLIMIT=$mem_limit
GOGC=$gogc
EOF
    mv -f "$tmp" "$env_file" 2>/dev/null || rm -f "$tmp"
}

# 计算 OpenRC rc_ulimit -n 值: 动态钳制 min(1048576, nr_open, hard_limit), 不可读时回退 131072.
_openrc_nofile_limit() {
    local nr_open_file=${is_nr_open_file:-/proc/sys/fs/nr_open}
    local target=1048576 nr_open= hard_limit= has_probe=0
    if [[ -r $nr_open_file ]]; then
        nr_open=$(cat "$nr_open_file" 2>/dev/null)
        if [[ $nr_open =~ ^[0-9]+$ && $nr_open -ge 1024 ]]; then
            has_probe=1
            ((nr_open < target)) && target=$nr_open
        fi
    fi
    hard_limit=${is_openrc_hard_limit:-$(ulimit -Hn 2>/dev/null)}
    if [[ $hard_limit =~ ^[0-9]+$ && $hard_limit -ge 1024 ]]; then
        has_probe=1
        ((hard_limit < target)) && target=$hard_limit
    fi
    if [[ $has_probe == 0 ]]; then
        echo 131072
    else
        echo "$target"
    fi
}

ensure_audit_user() {
    local audit_user=${is_audit_user:-$is_audit_name} nologin
    id -u "$audit_user" &>/dev/null && return 0
    nologin=$(type -P nologin || echo /sbin/nologin)
    if type -P useradd &>/dev/null; then
        useradd --system --no-create-home --shell "$nologin" --user-group "$audit_user" &>/dev/null ||
            useradd --system --no-create-home --shell "$nologin" "$audit_user" &>/dev/null || return 1
    elif type -P adduser &>/dev/null; then
        addgroup -S "$audit_user" &>/dev/null
        adduser -S -D -H -s "$nologin" -G "$audit_user" "$audit_user" &>/dev/null || return 1
    else
        return 1
    fi
}

fix_audit_permissions() {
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

install_service() {
    if [[ $is_systemd ]]; then
        install_service_systemd "$1"
    elif [[ $is_openrc ]]; then
        install_service_openrc "$1"
    fi
}

install_service_systemd() {
    local unit_dir=${is_systemd_dir:-/lib/systemd/system}
    local mem_mb sd_ver unit_start_limit= svc_start_limit= is_container=0
    mem_mb=$(_systemd_mem_mb)
    sd_ver=$(_systemd_major_version)
    _systemd_is_container && is_container=1
    # systemd >=229 将 StartLimit* 置于 [Unit], CentOS 7 (219) 置于 [Service].
    if ((sd_ver >= 229)); then
        unit_start_limit="StartLimitIntervalSec=60
StartLimitBurst=10"
    else
        svc_start_limit="StartLimitInterval=60
StartLimitBurst=10"
    fi
    mkdir -p "$unit_dir" 2>/dev/null
    case $1 in
    $is_core)
        local core_env="$is_core_dir/env" core_sandbox= core_oom=
        local core_log_dir=${is_log_dir:-/var/log/$is_core}
        is_doc_site=https://sing-box.sagernet.org/
        _systemd_write_go_env "$is_core" "$core_env" "$mem_mb"
        # 容器环境跳过 mount namespace 沙箱与负值 OOMScoreAdjust, 避免非特权 LXC/OpenVZ 报 226/NAMESPACE.
        if [[ $is_container == 0 ]]; then
            core_oom="OOMScoreAdjust=-500"
            core_sandbox="PrivateTmp=true
ProtectSystem=full
ReadWritePaths=$is_core_dir $core_log_dir"
        fi
        cat >"$unit_dir/$is_core.service" <<EOF
[Unit]
Description=$is_core_name Service
Documentation=$is_doc_site
After=network-online.target nss-lookup.target
Wants=network-online.target
${unit_start_limit:+$unit_start_limit}

[Service]
#User=nobody
User=root
NoNewPrivileges=true
EnvironmentFile=-$core_env
ExecStart=$is_core_bin run -c $is_config_json -C $is_conf_dir
Restart=on-failure
RestartSec=3s
RestartPreventExitStatus=23
${svc_start_limit:+$svc_start_limit}
TimeoutStopSec=10s
LimitNPROC=10000
LimitNOFILE=1048576
TasksMax=8192
${core_oom:+$core_oom}
${core_sandbox:+$core_sandbox}
#CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
#AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
        ;;
    caddy)
        local caddy_env="$is_core_dir/caddy.env" caddy_sandbox= caddy_oom=
        local caddy_dir=${is_caddy_dir:-/etc/caddy}
        _systemd_write_go_env caddy "$caddy_env" "$mem_mb"
        if [[ $is_container == 0 ]]; then
            caddy_oom="OOMScoreAdjust=-300"
            caddy_sandbox="PrivateTmp=true
ProtectSystem=full
ReadWritePaths=$caddy_dir"
        fi
        cat >"$unit_dir/caddy.service" <<EOF
#https://github.com/caddyserver/dist/blob/master/init/caddy.service
[Unit]
Description=Caddy
Documentation=https://caddyserver.com/docs/
After=network-online.target $is_core.service
Wants=network-online.target
${unit_start_limit:+$unit_start_limit}

[Service]
Type=notify
User=root
Group=root
NoNewPrivileges=true
EnvironmentFile=-$caddy_env
ExecStart=$is_caddy_bin run --environ --config $is_caddyfile --adapter caddyfile
ExecReload=$is_caddy_bin reload --config $is_caddyfile --adapter caddyfile
Restart=on-failure
RestartSec=3s
${svc_start_limit:+$svc_start_limit}
TimeoutStopSec=10s
LimitNPROC=10000
LimitNOFILE=1048576
${caddy_oom:+$caddy_oom}
${caddy_sandbox:+$caddy_sandbox}
#AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
        ;;
    $is_audit_name)
        local python_bin audit_user audit_group audit_caps= cpu_quota mem_high mem_max audit_io= audit_sandbox=
        python_bin=$(type -P python3)
        [[ $python_bin ]] || err "找不到 python3."
        audit_user=${is_audit_user:-$is_audit_name}
        if ensure_audit_user; then
            audit_group=$audit_user
            fix_audit_permissions
            audit_caps="AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE"
        else
            audit_user=root
            audit_group=root
        fi
        # 低配 MemoryMax>=384M 留足 mmap + 响应缓存 + 快照缓冲空间, 避免 cgroup v2 页缓存触发 OOM.
        if ((mem_mb <= 1024)); then
            cpu_quota=30%
            mem_high=192M
            mem_max=384M
        elif ((mem_mb <= 4096)); then
            cpu_quota=50%
            mem_high=256M
            mem_max=512M
        else
            cpu_quota=75%
            mem_high=384M
            mem_max=768M
        fi
        if [[ $is_container == 0 ]]; then
            audit_io="IOSchedulingClass=best-effort
IOSchedulingPriority=7"
            audit_sandbox="PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadOnlyPaths=$is_core_dir
ReadWritePaths=$is_audit_data_dir"
        fi
        cat >"$unit_dir/$is_audit_name.service" <<EOF
[Unit]
Description=$is_core_name Traffic Audit Service
After=network-online.target $is_core.service
Wants=network-online.target $is_core.service
${unit_start_limit:+$unit_start_limit}

[Service]
Type=simple
User=$audit_user
Group=$audit_group
WorkingDirectory=$is_audit_data_dir
ExecStart=$python_bin $is_audit_server --config $is_audit_config
Restart=on-failure
RestartSec=3s
${svc_start_limit:+$svc_start_limit}
TimeoutStopSec=10s
Nice=10
${audit_io:+$audit_io}
CPUQuota=$cpu_quota
MemoryHigh=$mem_high
MemoryMax=$mem_max
OOMScoreAdjust=500
TasksMax=128
LimitNOFILE=4096
UMask=0027
NoNewPrivileges=true
${audit_sandbox:+$audit_sandbox}
${audit_caps:+$audit_caps}

[Install]
WantedBy=multi-user.target
EOF
        ;;
    esac

    # 先 reload 再 enable, 确保 systemd 读取最新写入的单元定义.
    systemctl daemon-reload
    systemctl enable "$1"
}

install_service_openrc() {
    local init_dir=${is_openrc_dir:-/etc/init.d}
    local nofile_limit
    nofile_limit=$(_openrc_nofile_limit)
    mkdir -p "$init_dir" 2>/dev/null
    case $1 in
    $is_core)
        cat >"$init_dir/$is_core" <<EOF
#!/sbin/openrc-run

name="$is_core_name"
description="$is_core_name Service"

command="$is_core_bin"
command_args="run -c $is_config_json -C $is_conf_dir"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/$is_core/access.log"
error_log="/var/log/$is_core/error.log"

supervisor=supervise-daemon
rc_ulimit="-n $nofile_limit"
respawn_delay=3
respawn_max=10
respawn_period=60

start_pre() {
    checkpath -d -m 0755 "/var/log/$is_core"
}

depend() {
    need net
    after firewall
}
EOF
        chmod +x "$init_dir/$is_core"
        ;;
    caddy)
        cat >"$init_dir/caddy" <<EOF
#!/sbin/openrc-run

name="Caddy"
description="Caddy web server"

command="$is_caddy_bin"
command_args="run --environ --config $is_caddyfile --adapter caddyfile"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"

supervisor=supervise-daemon
rc_ulimit="-n $nofile_limit"
respawn_delay=3
respawn_max=10
respawn_period=60

depend() {
    need net
    after firewall
}
EOF
        chmod +x "$init_dir/caddy"
        ;;
    $is_audit_name)
        local python_bin
        python_bin=$(type -P python3)
        [[ $python_bin ]] || err "找不到 python3."
        cat >"$init_dir/$is_audit_name" <<EOF
#!/sbin/openrc-run

name="$is_core_name Traffic Audit"
description="$is_core_name Traffic Audit Service"

command="$python_bin"
command_args="$is_audit_server --config $is_audit_config"
command_background=true
pidfile="/run/\${RC_SVCNAME}.pid"
output_log="/var/log/$is_core/audit.log"
error_log="/var/log/$is_core/audit-error.log"

supervisor=supervise-daemon
rc_ulimit="-n 4096"
respawn_delay=3
respawn_max=10
respawn_period=60
umask 0027

start_pre() {
    checkpath -d -m 0755 "/var/log/$is_core"
    checkpath -d -m 0750 "$is_audit_data_dir"
}

depend() {
    need net
    after $is_core
}
EOF
        chmod +x "$init_dir/$is_audit_name"
        ;;
    esac

    # enable
    rc-update add "$1" default
}
