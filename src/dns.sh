is_dns_list=(
    1.1.1.1
    8.8.8.8
    h3://dns.google/dns-query
    h3://cloudflare-dns.com/dns-query
    h3://family.cloudflare-dns.com/dns-query
    set
    none
)
dns_set() {
    # 纯 Bash 比较版本号 (sing-box >= 1.12 启用新 DNS 配置格式), 兼容 BusyBox 无 sort -V
    local core_ver=${is_core_ver#v}
    local core_major core_minor new_json
    is_dns_new=
    core_ver=${core_ver%%[-+]*}
    IFS=. read -r core_major core_minor _ <<<"$core_ver"
    if [[ $core_major =~ ^[0-9]+$ && $core_minor =~ ^[0-9]+$ ]] &&
        ((10#$core_major > 1 || (10#$core_major == 1 && 10#$core_minor >= 12))); then
        is_dns_new=1
    fi
    if [[ $1 ]]; then
        case ${1,,} in
        11 | 1111)
            is_dns_use=${is_dns_list[0]}
            ;;
        88 | 8888)
            is_dns_use=${is_dns_list[1]}
            ;;
        gg | google)
            is_dns_use=${is_dns_list[2]}
            ;;
        cf | cloudflare)
            is_dns_use=${is_dns_list[3]}
            ;;
        nosex | family)
            is_dns_use=${is_dns_list[4]}
            ;;
        set)
            if [[ $2 ]]; then
                is_dns_use=${2,,}
            else
                ask string is_dns_use "请输入 DNS: "
            fi
            ;;
        none)
            is_dns_use=none
            ;;
        *)
            err "无法识别 DNS 参数: $*"
            return 1
            ;;
        esac
    else
        is_tmp_list=("${is_dns_list[@]}")
        ask list is_dns_use null "\n请选择 DNS:\n"
        if [[ $is_dns_use == "set" ]]; then
            ask string is_dns_use "请输入 DNS: "
        fi
    fi
    if [[ -z $is_dns_use || $is_dns_use =~ [[:space:][:cntrl:]] ]]; then
        err "无效的 DNS 参数: $is_dns_use"
        return 1
    fi
    is_dns_use_bak=$is_dns_use
    if [[ $is_dns_use == "none" ]]; then
        new_json=$(jq '.dns = {} | del(.route.default_domain_resolver)' "$is_config_json") || {
            err "生成 DNS 配置失败."
            return 1
        }
    else
        if [[ $is_dns_new ]]; then
            dns_set_server "$is_dns_use" || return 1
            new_json=$(jq \
                --arg type "$is_dns_type" \
                --arg server "$is_dns_use" \
                --arg port "$is_dns_port" \
                --arg path "$is_dns_path" \
                '
                ({tag: "dns", type: $type, server: $server, domain_resolver: "local"}
                 + (if $port != "" then {server_port: ($port | tonumber)} else {} end)
                 + (if ($type == "https" or $type == "h3") and $path != "" and $path != "/dns-query" then {path: $path} else {} end)
                ) as $srv
                | .dns.servers = [$srv, {tag: "local", type: "local"}]
                | .route.default_domain_resolver = "dns"
                ' "$is_config_json") || {
                err "生成 DNS 配置失败."
                return 1
            }
        else
            new_json=$(jq \
                --arg address "$is_dns_use" \
                '.dns.servers = [{address: $address, address_resolver: "local"}, {tag: "local", address: "local"}]' \
                "$is_config_json") || {
                err "生成 DNS 配置失败."
                return 1
            }
        fi
    fi
    write_config "$is_config_json" "$new_json" || return 1
    manage restart 9>&- &
    msg "\n已更新 DNS 为: $(_green "$is_dns_use_bak")\n"
}
dns_set_server() {
    # 拆分 scheme / host / 可选端口 / 可选路径, 兼容 IPv4、域名与 [IPv6]
    local raw=${1,,}
    local rest authority
    is_dns_type=udp
    is_dns_use=
    is_dns_port=
    is_dns_path=
    if [[ $raw == *"://"* ]]; then
        is_dns_type=${raw%%://*}
        rest=${raw#*://}
        case $is_dns_type in
        tcp | udp | tls | https | quic | h3)
            ;;
        *)
            err "无法识别 DNS 类型!"
            return 1
            ;;
        esac
        if [[ $rest == */* ]]; then
            authority=${rest%%/*}
            is_dns_path=/${rest#*/}
        else
            authority=$rest
        fi
    else
        authority=$raw
    fi
    if [[ $authority =~ ^\[([^]]+)\](:([0-9]+))?$ ]]; then
        is_dns_use=${BASH_REMATCH[1]}
        is_dns_port=${BASH_REMATCH[3]}
    elif [[ $authority != *:*:* && $authority =~ ^([^:]+):([0-9]+)$ ]]; then
        is_dns_use=${BASH_REMATCH[1]}
        is_dns_port=${BASH_REMATCH[2]}
    else
        is_dns_use=$authority
    fi
    if [[ -z $is_dns_use ]]; then
        err "无法识别 DNS 地址!"
        return 1
    fi
    if [[ $is_dns_port ]]; then
        if ((${#is_dns_port} > 5 || 10#$is_dns_port < 1 || 10#$is_dns_port > 65535)); then
            err "无效的 DNS 端口: $is_dns_port"
            return 1
        fi
        is_dns_port=$((10#$is_dns_port))
    fi
}