caddy_config() {
    local action=$1
    local bad_chars=$'[[:space:][:cntrl:]{};]'
    local target= content= ensure_add=0
    local add_content="# see https://233boy.com/$is_core/caddy-auto-tls/"

    if [[ $action != "new" ]]; then
        # 拒绝空白、换行、花括号、分号、控制字符及路径穿越, 防止 Caddyfile 注入
        if [[ -z $host || $host =~ $bad_chars || $host == */* || $host == *..* || $host == "." ]]; then
            err "无效的 Caddy 域名: $host"
            return 1
        fi
    fi
    is_caddy_site_file=$is_caddy_conf/${host}.conf

    case $action in
    new)
        if [[ $is_http_port =~ $bad_chars || $is_https_port =~ $bad_chars ]]; then
            err "无效的 Caddy 端口配置."
            return 1
        fi
        mkdir -p "$is_caddy_dir" "$is_caddy_dir/sites" "$is_caddy_conf" || {
            err "无法创建 Caddy 配置目录."
            return 1
        }
        target=$is_caddyfile
        printf -v content '%s\n' \
            "# don't edit this file #" \
            "# for more info, see https://233boy.com/$is_core/caddy-auto-tls/" \
            "# 不要编辑这个文件 #" \
            "# 更多相关请阅读此文章: https://233boy.com/$is_core/caddy-auto-tls/" \
            "# https://caddyserver.com/docs/caddyfile/options" \
            "{" \
            "  admin off" \
            "  http_port $is_http_port" \
            "  https_port $is_https_port" \
            "}" \
            "import $is_caddy_conf/*.conf" \
            "import $is_caddy_dir/sites/*.conf"
        content=${content%$'\n'}
        ;;
    *ws* | *http*)
        if [[ $path && $path =~ $bad_chars ]] || [[ $port =~ $bad_chars || $is_https_port =~ $bad_chars ]]; then
            err "无效的 Caddy 反向代理参数."
            return 1
        fi
        target=$is_caddy_site_file
        ensure_add=1
        printf -v content '%s\n' \
            "" \
            "${host}:${is_https_port} {" \
            "    reverse_proxy ${path} 127.0.0.1:${port}" \
            "    import ${is_caddy_site_file}.add" \
            "}"
        content=${content%$'\n'}
        ;;
    *h2*)
        if [[ $path && $path =~ $bad_chars ]] || [[ $port =~ $bad_chars || $is_https_port =~ $bad_chars ]]; then
            err "无效的 Caddy 反向代理参数."
            return 1
        fi
        target=$is_caddy_site_file
        ensure_add=1
        printf -v content '%s\n' \
            "" \
            "${host}:${is_https_port} {" \
            "    reverse_proxy ${path} h2c://127.0.0.1:${port} {" \
            "        transport http {" \
            $'\t\t\ttls_insecure_skip_verify' \
            $'\t\t}' \
            "    }" \
            "    import ${is_caddy_site_file}.add" \
            "}"
        content=${content%$'\n'}
        ;;
    *grpc*)
        if [[ $path && $path =~ $bad_chars ]] || [[ $port =~ $bad_chars || $is_https_port =~ $bad_chars ]]; then
            err "无效的 Caddy 反向代理参数."
            return 1
        fi
        target=$is_caddy_site_file
        ensure_add=1
        printf -v content '%s\n' \
            "" \
            "${host}:${is_https_port} {" \
            "    reverse_proxy /${path}/* h2c://127.0.0.1:${port}" \
            "    import ${is_caddy_site_file}.add" \
            "}"
        content=${content%$'\n'}
        ;;
    proxy)
        if [[ -z $proxy_site || $proxy_site =~ $bad_chars ]]; then
            err "无效的伪装网站地址: $proxy_site"
            return 1
        fi
        target=${is_caddy_site_file}.add
        printf -v content '%s\n' \
            "" \
            "reverse_proxy https://$proxy_site {" \
            "        header_up Host {upstream_hostport}" \
            "}"
        content=${content%$'\n'}
        ;;
    *)
        return 0
        ;;
    esac

    # 同目录原子写入, 若存在可执行 caddy 二进制则校验并在失败时回滚
    if ! (
        local tmp_file= tmp_add= backup_file=
        local had_target=0 replaced=0 created_add=0 rc=0
        trap '
            rc=$?
            [[ $tmp_file ]] && rm -f -- "$tmp_file"
            [[ $tmp_add ]] && rm -f -- "$tmp_add"
            if [[ $rc != 0 ]]; then
                if [[ $replaced == 1 ]]; then
                    if [[ $had_target == 1 && -f $backup_file ]]; then
                        mv -f -- "$backup_file" "$target"
                    else
                        rm -f -- "$target"
                    fi
                fi
                if [[ $created_add == 1 ]]; then
                    rm -f -- "${is_caddy_site_file}.add"
                fi
            fi
            [[ $backup_file ]] && rm -f -- "$backup_file"
            exit "$rc"
        ' EXIT
        trap 'exit 130' INT
        trap 'exit 143' TERM

        mkdir -p "${target%/*}" || exit 1
        if [[ $ensure_add == 1 && ! -f ${is_caddy_site_file}.add ]]; then
            tmp_add=$(mktemp "${is_caddy_site_file}.add.tmp.XXXXXX") || exit 1
            printf '%s\n' "$add_content" >"$tmp_add" || exit 1
            chmod 644 "$tmp_add" || exit 1
            mv -f -- "$tmp_add" "${is_caddy_site_file}.add" || exit 1
            tmp_add=
            created_add=1
        fi
        tmp_file=$(mktemp "${target}.tmp.XXXXXX") || exit 1
        printf '%s\n' "$content" >"$tmp_file" || exit 1
        chmod 644 "$tmp_file" || exit 1
        if [[ -n $is_caddy_bin && -x $is_caddy_bin && -f $target ]]; then
            backup_file=$(mktemp "${target}.bak.XXXXXX") || exit 1
            cp -p -- "$target" "$backup_file" || exit 1
            had_target=1
        fi
        mv -f -- "$tmp_file" "$target" || exit 1
        tmp_file=
        replaced=1
        if [[ -n $is_caddy_bin && -x $is_caddy_bin && -f $is_caddyfile ]]; then
            "$is_caddy_bin" validate --config "$is_caddyfile" --adapter caddyfile &>/dev/null || exit 2
        fi
        exit 0
    ); then
        err "Caddy 配置写入或校验失败, 已保留原配置."
        return 1
    fi
}
