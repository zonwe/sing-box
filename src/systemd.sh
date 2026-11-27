# detect init system
is_systemd=$(type -P systemctl)
is_openrc=$(type -P rc-service)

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
        install_service_systemd $1
    elif [[ $is_openrc ]]; then
        install_service_openrc $1
    fi
}

install_service_systemd() {
    case $1 in
    $is_core)
        is_doc_site=https://sing-box.sagernet.org/
        cat >/lib/systemd/system/$is_core.service <<<"
[Unit]
Description=$is_core_name Service
Documentation=$is_doc_site
After=network.target nss-lookup.target

[Service]
#User=nobody
User=root
NoNewPrivileges=true
ExecStart=$is_core_bin run -c $is_config_json -C $is_conf_dir
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
#CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
#AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target"
        ;;
    caddy)
        cat >/lib/systemd/system/caddy.service <<<"
#https://github.com/caddyserver/dist/blob/master/init/caddy.service
[Unit]
Description=Caddy
Documentation=https://caddyserver.com/docs/
After=network.target network-online.target
Requires=network-online.target

[Service]
Type=notify
User=root
Group=root
ExecStart=$is_caddy_bin run --environ --config $is_caddyfile --adapter caddyfile
ExecReload=$is_caddy_bin reload --config $is_caddyfile --adapter caddyfile
TimeoutStopSec=5s
LimitNPROC=10000
LimitNOFILE=1048576
PrivateTmp=true
ProtectSystem=full
#AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target"
        ;;
    $is_audit_name)
        local python_bin audit_user audit_group audit_caps=
        python_bin=$(type -P python3)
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
        cat >/lib/systemd/system/$is_audit_name.service <<EOF
[Unit]
Description=$is_core_name Traffic Audit Service
After=network-online.target $is_core.service
Wants=network-online.target $is_core.service

[Service]
Type=simple
User=$audit_user
Group=$audit_group
WorkingDirectory=$is_audit_data_dir
ExecStart=$python_bin $is_audit_server --config $is_audit_config
Restart=on-failure
RestartSec=3s
UMask=0027
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectHome=true
ReadOnlyPaths=$is_core_dir
ReadWritePaths=$is_audit_data_dir
${audit_caps:+$audit_caps}

[Install]
WantedBy=multi-user.target
EOF
        ;;
    esac

    # enable, reload
    systemctl enable $1
    systemctl daemon-reload
}

install_service_openrc() {
    case $1 in
    $is_core)
        cat >/etc/init.d/$is_core <<EOF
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

depend() {
    need net
    after firewall
}
EOF
        chmod +x /etc/init.d/$is_core
        ;;
    caddy)
        cat >/etc/init.d/caddy <<EOF
#!/sbin/openrc-run

name="Caddy"
description="Caddy web server"

command="$is_caddy_bin"
command_args="run --environ --config $is_caddyfile --adapter caddyfile"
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
    $is_audit_name)
        local python_bin
        python_bin=$(type -P python3)
        cat >/etc/init.d/$is_audit_name <<EOF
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
umask 0027

depend() {
    need net
    after $is_core
}
EOF
        chmod +x /etc/init.d/$is_audit_name
        ;;
    esac

    # enable
    rc-update add $1 default
}
