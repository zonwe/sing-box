is_xray_sh=/etc/xray/sh/src/core.sh
is_v2ray_sh=/etc/v2ray/sh/src/core.sh
is_xray_conf=/etc/xray/conf
is_v2ray_conf=/etc/v2ray/conf
in_conf() {
    local import_ok=0 backup_dir backup_name
    is_not_in_conf=
    is_tips_msg=
    is_conf_args=$(jq '.inbounds[0]|.protocol,.port,(.settings|(.clients[0]|.id,.password),.method,.password,.port,.address,(.accounts[0]|.user,.pass)),(.streamSettings|.network,.security,.tcpSettings.header.type,(.wsSettings|.path,.headers.Host),(.httpSettings|.path,.host[0]),(.realitySettings|.serverNames[0],.publicKey,.privateKey))' "$1")
    [[ $? != 0 ]] && warn "无法读取此文件: $1" && return 1
    is_up_var_set=(null is_protocol port uuid trojan_password ss_method ss_password door_port door_addr is_socks_user is_socks_pass net is_reality net_type ws_path ws_host h2_path h2_host is_servername is_public_key is_private_key)
    i=0
    for v in $(sed 's/""/null/g;s/"//g' <<<"$is_conf_args"); do
        ((i++))
        export ${is_up_var_set[$i]}="${v}"
    done
    for v in ${is_up_var_set[@]}; do
        [[ ${!v} == 'null' ]] && unset $v
    done
    path="${ws_path}${h2_path}"
    host="${ws_host}${h2_host}"
    [[ ! $uuid ]] && uuid=$trojan_password
    if [[ $host ]]; then
        if [[ $is_caddy && -f $is_caddy_conf/$host.conf ]]; then
            tmp_tlsport=$(grep -E -o "$host:[1-9][0-9]*" "$is_caddy_conf/$host.conf" | head -n1 | sed 's/.*://')
        fi
        [[ $tmp_tlsport ]] && https_port=$tmp_tlsport
        add "$is_protocol-$net-tls" && import_ok=1
    else
        case $is_protocol in
        vmess | vless)
            [[ $net_type == "http" ]] && {
                net=http
                is_tips_msg="新配置文件名: (VMess-HTTP-$port.json)"
            }
            [[ $is_reality == "reality" ]] && net=reality
            add "$net" && import_ok=1
            ;;
        dokodemo-door)
            is_tips_msg="新配置文件名: (Direct-$port.json)"
            add door && import_ok=1
            ;;
        *socks*)
            add "$is_protocol" && import_ok=1
            ;;
        *)
            is_not_in_conf=1
            msg "不支持导入 $1"
            ;;

        esac
    fi
    if [[ $import_ok == 1 && ! $is_not_in_conf ]]; then
        backup_dir="$is_core_dir/backups/import"
        mkdir -p "$backup_dir" && chmod 700 "$backup_dir" || {
            warn "无法创建导入备份目录, 已保留源文件: $1"
            return 1
        }
        backup_name=${1##*/}
        [[ -e $backup_dir/$backup_name ]] && backup_name="$(date +%s)-$$-$backup_name"
        msg "导入: $1 $is_tips_msg"
        mv -f -- "$1" "$backup_dir/$backup_name"
    elif [[ ! $is_not_in_conf ]]; then
        warn "导入失败, 已保留源文件: $1"
        return 1
    fi
}
is_change=1
is_dont_auto_exit=1
is_dont_test_host=1
if [[ -f $is_xray_sh && -d $is_xray_conf ]]; then
    is_list=($(ls $is_xray_conf | grep .json | grep -E -iv '^(VMess|VLESS|Trojan)-(mKCP|gRPC)-|dynamic-port-.*-link' | sed "s#^#$is_xray_conf/#"))
fi
if [[ -f $is_v2ray_sh && -d $is_v2ray_conf ]]; then
    is_list+=($(ls $is_v2ray_conf | grep .json | grep -E -iv '^(VMess|VLESS|Trojan)-(mKCP|gRPC)-|dynamic-port-.*-link' | sed "s#^#$is_v2ray_conf/#"))
fi
[[ ${is_list[@]} =~ "xray" ]] && is_xray_in=1
[[ ${is_list[@]} =~ "v2ray" ]] && is_v2ray_in=1
[[ $is_xray_in ]] && xray stop
[[ $is_v2ray_in ]] && v2ray stop
if [[ ${is_list[@]} ]]; then
    msg "开始导入配置..."
    # 顺序在独立子 shell 中执行, 消除并发写竞态同时隔离各配置的全局状态
    is_acl_sync_defer=1
    is_import_any=0
    for i in "${is_list[@]}"; do
        ( in_conf "$i" )
        [[ ! -e $i ]] && is_import_any=1
    done
    is_acl_sync_defer=
    is_dont_auto_exit=
    manage restart 9>&- &
    [[ $is_import_any == 1 ]] && declare -F acl_sync_hook >/dev/null && acl_sync_hook
    [[ $is_xray_in ]] && xray restart 9>&- &
    [[ $is_v2ray_in ]] && v2ray restart 9>&- &
    [[ ${is_list[@],,} =~ "tls" && $is_caddy ]] && manage restart caddy 9>&- &

else
    err "没有找到可导入的配置..."
fi