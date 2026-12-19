#!/bin/bash

author=233boy
# github=https://github.com/233boy/sing-box

# bash fonts colors
red='\e[31m'
yellow='\e[33m'
gray='\e[90m'
green='\e[92m'
blue='\e[94m'
magenta='\e[95m'
cyan='\e[96m'
none='\e[0m'

_red() { echo -e ${red}$@${none}; }
_blue() { echo -e ${blue}$@${none}; }
_cyan() { echo -e ${cyan}$@${none}; }
_green() { echo -e ${green}$@${none}; }
_yellow() { echo -e ${yellow}$@${none}; }
_magenta() { echo -e ${magenta}$@${none}; }
_red_bg() { echo -e "\e[41m$@${none}"; }

_rm() {
    rm -rf "$@"
}
_cp() {
    cp -rf "$@"
}
_sed() {
    sed -i "$@"
}
_mkdir() {
    mkdir -p "$@"
}

is_err=$(_red_bg 错误!)
is_warn=$(_red_bg 警告!)

err() {
    echo -e "\n$is_err $@\n"
    [[ $is_dont_auto_exit ]] && return 1
    exit 1
}

warn() {
    echo -e "\n$is_warn $@\n"
}

# load bash script.
load() {
    . $is_sh_dir/src/$1
}

# Keep TLS certificate verification enabled for downloads.
_wget() {
    # [[ $proxy ]] && export https_proxy=$proxy
    wget "$@"
}

# apt-get, dnf, yum, zypper or apk
cmd=$(type -P apt-get || type -P dnf || type -P yum || type -P zypper || type -P apk)

# x64
case $(uname -m) in
amd64 | x86_64)
    is_arch="amd64"
    ;;
*aarch64* | *armv8*)
    is_arch="arm64"
    ;;
*)
    err "此脚本仅支持 64 位系统..."
    ;;
esac

is_core=sing-box
is_core_name=sing-box
is_core_dir=/etc/$is_core
is_core_bin=$is_core_dir/bin/$is_core
is_core_repo=SagerNet/$is_core
is_conf_dir=$is_core_dir/conf
is_log_dir=/var/log/$is_core
is_sh_bin=/usr/local/bin/$is_core
is_sh_dir=$is_core_dir/sh
is_sh_repo=zonwe/$is_core
is_pkg="wget unzip tar qrencode bash"
is_config_json=$is_core_dir/config.json
is_audit_name=${is_core}-audit
is_audit_dir=$is_core_dir/audit
is_audit_config=$is_audit_dir/config.json
is_audit_data_dir=/var/lib/$is_audit_name
is_audit_database=$is_audit_data_dir/audit.db
is_audit_server=$is_sh_dir/src/audit/server.py
is_caddy_bin=/usr/local/bin/caddy
is_caddy_dir=/etc/caddy
is_caddy_repo=caddyserver/caddy
is_caddyfile=$is_caddy_dir/Caddyfile
is_caddy_conf=$is_caddy_dir/$author
is_systemd=$(type -P systemctl)
is_openrc=$(type -P rc-service)
if [[ $is_systemd ]]; then
    if [[ -f /etc/systemd/system/caddy.service || -f /lib/systemd/system/caddy.service ]] ||
        systemctl list-unit-files caddy.service &>/dev/null; then
        is_caddy_service=1
    fi
elif [[ $is_openrc ]]; then
    [[ -f /etc/init.d/caddy ]] && is_caddy_service=1
fi
is_http_port=80
is_https_port=443

# core ver
is_core_ver=$($is_core_bin version | head -n1 | cut -d " " -f3)

# 按需生成自签 TLS 证书, 避免只读命令启动时产生写入副作用
is_tls_cer=$is_core_dir/bin/tls.cer
is_tls_key=$is_core_dir/bin/tls.key
ensure_tls_keypair() {
    [[ -f $is_tls_cer && -f $is_tls_key ]] && return 0
    local is_tls_tmp=${is_tls_key/key/tmp}
    mkdir -p "${is_tls_cer%/*}" 2>/dev/null || return 1
    $is_core_bin generate tls-keypair tls -m 456 >"$is_tls_tmp" || {
        rm -f -- "$is_tls_tmp"
        return 1
    }
    awk '/BEGIN PRIVATE KEY/,/END PRIVATE KEY/' "$is_tls_tmp" >"$is_tls_key"
    awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/' "$is_tls_tmp" >"$is_tls_cer"
    rm -f -- "$is_tls_tmp"
}

if [[ $(pgrep -f $is_core_bin) ]]; then
    is_core_status=$(_green running)
else
    is_core_status=$(_red_bg stopped)
    is_core_stop=1
fi
if [[ -f $is_audit_config ]]; then
    if [[ $(pgrep -f "$is_audit_server --config $is_audit_config$") ]]; then
        is_audit_status=$(_green running)
    else
        is_audit_status=$(_red_bg stopped)
        is_audit_stop=1
    fi
fi
if [[ -f $is_caddy_bin && -d $is_caddy_dir && $is_caddy_service ]]; then
    is_caddy=1
    if [[ $is_systemd ]]; then
        [[ -f /lib/systemd/system/caddy.service && ! $(grep '\-\-adapter caddyfile' /lib/systemd/system/caddy.service) ]] && {
            warn "检测到旧版 caddy.service, 建议以 root 运行: $is_core fix-caddyfile"
        }
    fi
    is_caddy_ver=$($is_caddy_bin version | head -n1 | cut -d " " -f1)
    if [[ -f $is_caddyfile ]]; then
        is_tmp_http_port=$(grep -E '^ {2,}http_port|^http_port' "$is_caddyfile" | grep -E -o '[0-9]+')
        is_tmp_https_port=$(grep -E '^ {2,}https_port|^https_port' "$is_caddyfile" | grep -E -o '[0-9]+')
        [[ $is_tmp_http_port ]] && is_http_port=$is_tmp_http_port
        [[ $is_tmp_https_port ]] && is_https_port=$is_tmp_https_port
    fi
    if [[ $(pgrep -f $is_caddy_bin) ]]; then
        is_caddy_status=$(_green running)
    else
        is_caddy_status=$(_red_bg stopped)
        is_caddy_stop=1
    fi
fi

load core.sh
[[ ${#args[@]} -eq 0 ]] && args=(main)
main "${args[@]}"
