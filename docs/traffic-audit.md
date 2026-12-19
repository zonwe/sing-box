# sing-box 流量审计部署与使用

本文介绍本项目全新安装时默认启用的流量审计服务，以及如何访问
Web 仪表盘、筛选和导出数据、调整保留策略、备份恢复和排查故障。

> 流量审计会记录来源 IP、配置文件、可识别的 UUID/用户、目标地址、端口、协议、路由和流量等信息。
> 部署前请确认符合所在地法律、服务条款和隐私要求，并只向授权人员开放页面。

## 1. 功能概览

流量审计以独立服务运行，不会把 Web 逻辑放进 sing-box 主进程。

```text
客户端流量
    │
    ▼
sing-box ── 本机 Clash API ──► sing-box-audit
                                    │
                     ┌──────────────┴──────────────┐
                     ▼                             ▼
          SQLite 持久化数据库                 Web/API 服务
      /var/lib/sing-box-audit/            127.0.0.1:9091
                     │                             │
                     └──────────────┬──────────────┘
                                    ▼
                         展示、筛选、CSV/JSON 导出
```

默认设置：

| 项目 | 默认值 |
| --- | --- |
| 服务名 | `sing-box-audit` |
| Web 监听 | `127.0.0.1:9091` |
| 采集间隔 | 1 秒（无连接且无流量时 5 秒） |
| 页面刷新间隔 | 15 秒（页面在后台时暂停） |
| 数据保留 | 90 天 |
| 数据库 | `/var/lib/sing-box-audit/audit.db` |
| 服务配置 | `/etc/sing-box/audit/config.json` |
| 程序文件 | `/etc/sing-box/sh/src/audit/` |
| 鉴权 | Bearer 访问令牌 |

审计服务通过 sing-box Clash API 的 `/connections` 接口读取总流量和活动连接。
总流量按核心累计计数增量持久化；每条活动连接也按采集周期计算上传、下载增量，再按
来源 IP、配置身份和分钟聚合到独立的用量采样表。分钟聚合可避免长期运行时按连接、按秒
产生过量数据库记录。页面既可按配置文件汇总来源 IP、用户、连接数和流量，也可继续查看
IP / 配置 / 用户明细。因此，跨越时间范围的长连接只会把所选分钟内观察到的增量计入
配置汇总和 IP / 配置汇总；自定义起止时间按覆盖到的整分钟统计。

「流量目标」排行榜读的是另一张采样表，它按 5 分钟聚合。排行榜只按整个时间范围汇总出
前几名，不展示时间点，因此不需要分钟级分辨率；较粗的桶可以把该表的记录数降到五分之一，
明显减少每次刷新时扫描的数据量。配置汇总和 IP / 配置汇总仍保持分钟级。

流量路径图同样改成读采样表：采集线程把每次轮询的增量按「来源 IP + 配置 + 路由 + 目标」
累加到 5 分钟桶里，页面因此不再对时间窗口内的连接明细做分组统计。代价与配置汇总一致：
长连接只把窗口内观测到的增量计入路径图，而不是把整个生命周期的累计字节算进每个与它重叠
的窗口；从旧版本升级后这张表从空开始累积，历史窗口的路径会按新采集到的流量逐步补齐。

本项目生成的每个代理配置文件对应一个带同名 tag 的入站。审计服务会优先使用 Clash API
返回的用户字段；核心未返回用户时，则通过入站 tag 只读匹配 `/etc/sing-box/conf/*.json`。
配置中只有一个 UUID 用户时，页面显示该 UUID；密码类协议不会把密码复制到审计数据库，
而是使用配置文件名作为身份。手工在同一个入站中配置多个用户、且核心没有返回用户字段时，
只能统计到该配置文件，无法进一步区分其中的用户。

核心重启导致总计数回退时，服务会自动建立新基线，不会清空既有历史数据。连接明细每秒
采样，持续时间短于采样周期的极短连接可能不出现在明细和 IP / 配置汇总中，但其字节数
仍会进入总流量统计。

从旧版审计服务升级时，原有总流量采样、连接记录、配置和数据库都会保留，数据库结构会
在服务启动时自动迁移。旧连接只保存累计值，无法反推出过去每一分钟属于哪个 IP/配置的
增量，因此 IP / 配置区间用量从升级后首次成功采集开始累计，不会伪造历史归属数据。

## 2. 部署前准备

### 2.1 支持环境

- Ubuntu、Debian、CentOS、SUSE 或 Alpine Linux。
- systemd 或 OpenRC。
- amd64 或 arm64。
- 已通过本项目安装 sing-box，或准备执行全新安装。
- root 权限。
- sing-box 核心需要包含 Clash API 支持；启用时会自动执行配置检查。

Python 3 和标准库 `sqlite3` 是审计服务唯一的新增运行时依赖。全新安装默认启用审计，
如果系统缺少 Python 3，脚本会使用当前发行版的包管理器自动安装；使用 `--no-audit`
跳过审计时不会安装该依赖。已有安装首次执行 `sing-box audit enable` 时也会自动检查依赖。

可先手动检查：

```bash
python3 --version
python3 -c 'import sqlite3; print(sqlite3.sqlite_version)'
```

### 2.2 重要影响

首次启用会：

1. 检查并按需安装 Python 3。
2. 创建 `/etc/sing-box/audit` 和 `/var/lib/sing-box-audit`。
3. 复用现有 sing-box Clash API；若不存在，则在 `config.json` 中创建只监听本机的
   Clash API 和随机密钥。
4. 检查 sing-box 配置。
5. 安装并启用 `sing-box-audit` systemd/OpenRC 服务。
6. 若新建了 Clash API，重启一次 sing-box。

启用过程不会读取数据包内容，也不会修改防火墙或内核网络设置。

## 3. 安装或更新脚本

根据部署场景选择下面一种方式。

### 3.1 全新安装

在受支持的 Linux 服务器上以 root 身份执行一键安装：

```bash
bash <(wget -qO- https://raw.githubusercontent.com/zonwe/sing-box/main/install.sh)
```

无需下载整个仓库。`install.sh` 会从本仓库的 GitHub Release 下载发布包。
全新安装完成后会自动启用审计，默认监听 `127.0.0.1:9091`，并在终端显示随机访问令牌。

如需在安装时自定义监听地址和端口：

```bash
bash <(wget -qO- https://raw.githubusercontent.com/zonwe/sing-box/main/install.sh) --audit-listen 0.0.0.0 --audit-port 9091
```

如不需要审计，可显式关闭默认行为：

```bash
bash <(wget -qO- https://raw.githubusercontent.com/zonwe/sing-box/main/install.sh) --no-audit
```

如需审查源码或进行本地修改，也可以获取完整仓库后安装：

```bash
git clone https://github.com/zonwe/sing-box.git
cd sing-box
bash install.sh --local-install
```

`install.sh` 会安装 sing-box 主服务并生成默认代理配置。请注意，这不是只安装审计服务，
不要在已有 sing-box 安装上重复执行；已有安装请使用下一节的方法。

### 3.2 已安装服务器：迁移到本仓库

如果服务器原来安装的是 `233boy/sing-box`，它的 `sing-box update.sh` 仍指向原作者仓库。
执行下面的一次性迁移，把管理脚本更新源切换到本仓库：

```bash
bash <(wget -qO- https://raw.githubusercontent.com/zonwe/sing-box/main/install.sh) --script-update
sing-box audit enable
```

`--script-update` 只覆盖 `/etc/sing-box/sh` 下的管理脚本，不重装 sing-box，不修改
`/etc/sing-box/conf` 中的代理配置，也不会删除 `/etc/sing-box/audit` 或
`/var/lib/sing-box-audit` 中的配置和数据库。迁移后再执行 `sing-box update.sh` 时，
脚本会从本仓库获取更新。

在线更新下载的是最新 Release 的 `code.tar.gz`，不是 `main` 分支源码。仅推送提交不会
更新发布包；维护者需要提升脚本版本号并发布同名 tag，等待检查通过和发布完成。如果
服务端提示“当前已经是最新版本”，请先确认新版本 Release 已发布，再执行更新命令。

### 3.3 已安装服务器：部署当前本地源码

如需在正式发布前测试当前工作区代码，把仓库复制或克隆到服务器，然后执行：

```bash
cd /path/to/sing-box
cp -a src/. /etc/sing-box/sh/src/
cp -f sing-box.sh /etc/sing-box/sh/sing-box.sh
chmod +x /etc/sing-box/sh/sing-box.sh
sing-box audit enable
```

原来的 `/usr/local/bin/sing-box` 和 `/usr/local/bin/sb` 会继续指向
`/etc/sing-box/sh/sing-box.sh`，无需重新建立链接。

如果服务器上的脚本包含本地定制，请先备份 `/etc/sing-box/sh`，再决定是否覆盖。

## 4. 启用与访问

### 4.1 已有安装手动启用

全新安装已经默认完成此步骤。使用 `--script-update` 迁移的已有安装，推荐手动启用只监听
本机的默认设置：

```bash
sing-box audit enable
```

成功后会显示页面地址和随机访问令牌，例如：

```text
审计页面: http://127.0.0.1:9091/
访问令牌: <随机令牌>
```

令牌不会写入页面 URL。以后可重新查看：

```bash
sing-box audit url
sing-box audit token
sing-box audit status
```

### 4.2 指定监听地址和端口

首次启用时可指定 IPv4、IPv6 或 `localhost` 地址和端口：

```bash
sing-box audit enable 127.0.0.1 9191
sing-box audit enable ::1 9191
```

如确实需要监听全部网卡：

```bash
sing-box audit enable 0.0.0.0 9091
```

已有审计配置时可重复执行同一命令更新监听地址和端口；不传参数则保留原来的监听配置，
仅重新安装并启动服务。配置会先验证，服务无法启动时会自动恢复原监听配置。

`0.0.0.0` 会让所有可到达服务器端口的主机看到登录页。即使 API 仍有令牌保护，
也应同时配置防火墙来源限制和 HTTPS 反向代理。更推荐保持默认监听并使用 SSH 转发。

### 4.3 验证部署

```bash
sing-box audit status
sing-box status
```

systemd：

```bash
systemctl status sing-box-audit --no-pager
systemctl is-enabled sing-box-audit
ss -lntp | grep 9091
```

OpenRC：

```bash
rc-service sing-box-audit status
rc-update show | grep sing-box-audit
ss -lntp | grep 9091
```

本机健康检查不需要访问令牌：

```bash
curl http://127.0.0.1:9091/api/health
```

预期返回类似：

```json
{"ok":true,"service":"sing-box-audit","version":"1.3.5","auth_required":true,"refresh_interval":15}
```

## 5. 访问 Web 仪表盘

### 5.1 SSH 端口转发（推荐）

在自己的电脑上运行：

```bash
ssh -L 9091:127.0.0.1:9091 root@服务器IP
```

保持 SSH 会话连接，然后打开：

```text
http://127.0.0.1:9091/
```

输入服务器上 `sing-box audit token` 显示的访问令牌。令牌只保存在当前浏览器标签页的
`sessionStorage` 中，关闭标签页后需要重新输入。

如果审计服务使用了其他端口，请同步修改 SSH 命令两侧端口。例如服务监听 9191：

```bash
ssh -L 9191:127.0.0.1:9191 root@服务器IP
```

### 5.2 HTTPS 反向代理

如需长期从公网或内网访问，保持审计服务监听 `127.0.0.1`，由现有 Nginx、Caddy 或
其他网关提供 HTTPS。以下是 Nginx 基本示例：

```nginx
server {
    listen 443 ssl;
    server_name audit.example.com;

    ssl_certificate     /path/to/fullchain.pem;
    ssl_certificate_key /path/to/private.key;

    location / {
        proxy_pass http://127.0.0.1:9091;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

还应至少采用一种额外保护：

- 在反向代理后面运行时，建议先执行 `sing-box audit set trusted-proxies 127.0.0.1,::1`，否则所有外部请求在服务端看来都来自 `127.0.0.1`，单个客户端输错令牌触发 429 限流后会连带影响其他用户及本机 `audit status` / `audit export`。
- 只允许管理网段或 VPN 网段访问。
- 在反向代理增加 Basic Auth、单点登录或访问策略。
- 在云安全组或主机防火墙限制 443 的来源。
- 不要把访问令牌写进 URL、网页源码、公开日志或聊天记录。

## 6. 仪表盘使用

登录后页面提供：

- 当前上传、下载和总速率，以及总流量、活动连接、来源 IP 和目标数量。
- 1 小时、6 小时、24 小时、7 天、30 天、全部历史或自定义起止时间的上传/下载趋势图。
- 以面积表示流量占比的热门目标图，以及按配置文件拆分上传/下载的横向堆叠图。
- 按浏览器本地时间汇总的星期/小时访问热力图。
- 展示“来源 IP → 配置 → 路由 → 目标”关系的流量路径图。
- 按配置文件汇总所选时间段的来源 IP 数、可识别用户数、连接数、上传、下载和合计流量。
- 按来源 IP、配置文件和 UUID/用户汇总所选时间段的上传、下载、合计、连接数及首次/最后流量时间。
- 连接开始时间、来源、目标、用户/入站、协议、路由、上传、下载和状态。
- 按 IP、配置文件、UUID/用户、关键词、协议和连接状态筛选。
- 分页浏览。
- 按当前时间范围和筛选条件导出配置汇总、IP / 配置汇总或连接明细 CSV/JSON。

原始连接和汇总表格默认收纳在页面底部的“详细记录”中，需要时展开并切换页签即可，
不会挤占主要图表的展示空间。

速率使用最近一次成功采集的字节增量除以实际采集间隔；首次采集仅建立基线，长时间没有
新样本时速率显示为零。网络或 SQLite 错误会触发自动重试，连续失败时退避至最多 15 秒，
成功后恢复设置的采集间隔。`/api/health` 中的 `ok` 表示 Web 服务可访问，
`collector_running`、`collector_connected` 和 `collector_failures` 分别表示采集线程存活、
最近采集正常以及连续失败次数，`refresh_interval` 是页面应该采用的刷新间隔（秒）。
`/api/health` 和 `/api/summary` 都带 `version`，可用于确认服务器上运行的服务版本。

页面按服务下发的间隔刷新，默认 15 秒，并且只会在上一轮请求结束后再排下一次，因此单轮变慢
不会叠加并发；标签页切到后台后页面完全停止刷新，切回来时立即补一轮。采集服务默认每 1 秒
读取一次 sing-box 状态，在没有连接也没有流量的空闲期自动放慢到 5 秒。页面关闭不会停止采集，
只要 `sing-box-audit` 服务运行，数据就会继续写入 SQLite。

## 7. 命令行使用

查看完整帮助：

```bash
sing-box audit help
```

### 7.1 服务管理

```bash
sing-box audit start
sing-box audit stop
sing-box audit restart
sing-box audit status
```

也可使用原管理命令：

```bash
sing-box start audit
sing-box stop audit
sing-box restart audit
```

### 7.2 修改配置

修改监听地址：

```bash
sing-box audit set listen 127.0.0.1
```

修改 Web 端口：

```bash
sing-box audit set port 9191
```

修改数据保留天数，允许范围为 1–3650：

```bash
sing-box audit set retention 30
```

修改采集间隔，允许范围为 1–60 秒：

```bash
sing-box audit set interval 5
```

修改空闲采集间隔，允许范围为 0–60 秒；空闲指没有连接且没有流量，0 表示不降频：

```bash
sing-box audit set idle 5
```

修改页面刷新间隔，允许范围为 5–3600 秒：

```bash
sing-box audit set refresh 30
```

页面刷新间隔由服务下发给浏览器，改完刷新页面即可生效；标签页在后台时始终不刷新。

重新生成访问令牌：

```bash
sing-box audit set token reset
```

设置自定义访问令牌，至少 16 个字符：

```bash
sing-box audit set token 'replace-with-a-long-random-token'
```

修改成功后审计服务会自动重启。如果新配置无法启动，脚本会恢复原配置。

### 7.3 命令行导出

语法：

```text
sing-box audit export [csv|json] [1h|6h|24h|7d|30d|all|start..end] [输出文件]
```

示例：

```bash
# 导出最近 24 小时，自动在当前目录生成带时间戳的文件
sing-box audit export csv 24h

# 导出最近 7 天到指定文件
sing-box audit export csv 7d /root/sing-box-audit-7d.csv

# 导出自定义起止时间
sing-box audit export json 2026-08-01T00:00:00Z..2026-08-02T00:00:00Z /root/sing-box-audit-custom.json

# 导出全部保留数据为 JSON
sing-box audit export json all /root/sing-box-audit-all.json
```

CSV/JSON 导出包含连接 ID、开始/结束时间、最后采集时间、连接状态、网络类型、入站、
配置文件、来源和目标、用户、协议、进程、出站链、规则以及上传/下载字节数。时间字段
使用 Unix 时间戳；Web 页面会按浏览器本地时区显示。

如需导出按来源 IP、配置文件和 UUID/用户聚合后的区间用量，使用 `report`：

```text
sing-box audit report [csv|json] [1h|6h|24h|7d|30d|all] [输出文件]
```

```bash
# 导出最近 7 天每个 IP / 配置身份的汇总用量
sing-box audit report csv 7d

# 导出全部保留用量为 JSON
sing-box audit report json all /root/sing-box-audit-usage.json
```

汇总导出包含来源 IP、配置文件、UUID/用户、首次和最后流量时间、连接数以及上传、下载、
总字节数。Web 页面 IP / 配置面板中的 CSV/JSON 按钮导出相同数据，并支持自定义起止时间；
页面顶部的“导出连接 CSV”继续导出原有连接明细。

如需仅按配置文件聚合区间用量，使用 `config-report`：

```text
sing-box audit config-report [csv|json] [1h|6h|24h|7d|30d|all] [输出文件]
```

```bash
# 导出最近 7 天每个配置文件的汇总用量
sing-box audit config-report csv 7d

# 导出全部保留用量为 JSON
sing-box audit config-report json all /root/sing-box-audit-config-usage.json
```

配置汇总包含配置文件、首次和最后流量时间、独立来源 IP 数、可识别用户数、连接数以及
上传、下载和总字节数。Web 页面“配置文件流量”面板中的 CSV/JSON 按钮导出相同数据。

导出采用分批流式传输（HTTP/1.1 使用 `Transfer-Encoding: chunked`，请求带 `Accept-Encoding: gzip` 时启用流式 gzip 压缩），不再把完整导出写入 `/tmp` 临时文件，避免历史记录较多时占满内存或临时目录，且批次之间会释放 SQLite 读事务以免阻塞 WAL checkpoint。

### 7.4 手动清理历史数据

删除指定天数以前的数据：

```bash
sing-box audit purge 30   # 删除 30 天以前的数据
sing-box audit purge 0    # 清空全部历史审计数据（活动连接保留）
```

上面的命令表示删除指定天数以前的总流量采样、连接增量采样和已结束连接。活动连接不会被删除；传 `0` 可清空全部历史采样和已结束连接。

服务本身还会根据 `retention_days` 每小时自动检查并清理过期数据。

## 8. 持久化、备份与恢复

### 8.1 持久化文件

默认数据库：

```text
/var/lib/sing-box-audit/audit.db
```

SQLite 运行期间还可能出现：

```text
/var/lib/sing-box-audit/audit.db-wal
/var/lib/sing-box-audit/audit.db-shm
```

服务配置：

```text
/etc/sing-box/audit/config.json
```

配置文件包含 Web 访问令牌和 sing-box API 密钥，默认权限为 `0600`；数据库默认权限为
`0640`，目录权限为 `0750`。不要把这些文件提交到 Git 或发送给无关人员。

### 8.2 安全备份

最简单可靠的方式是在短暂停止审计服务后备份整个数据目录：

```bash
sing-box audit stop
tar -C /var/lib -czf /root/sing-box-audit-backup-$(date +%Y%m%d).tar.gz sing-box-audit
cp -a /etc/sing-box/audit/config.json /root/sing-box-audit-config-$(date +%Y%m%d).json
sing-box audit start
```

备份文件包含敏感审计数据和令牌，应使用受限权限保存：

```bash
chmod 600 /root/sing-box-audit-backup-*.tar.gz
chmod 600 /root/sing-box-audit-config-*.json
```

### 8.3 恢复数据库

目标服务器应先完成脚本更新并执行一次 `sing-box audit enable`，让服务和目录结构创建完成。
然后恢复数据库：

```bash
sing-box audit stop
mv /var/lib/sing-box-audit /var/lib/sing-box-audit.before-restore
tar -C /var/lib -xzf /root/sing-box-audit-backup-YYYYMMDD.tar.gz
chown -R root:root /var/lib/sing-box-audit
chmod 750 /var/lib/sing-box-audit
chmod 640 /var/lib/sing-box-audit/audit.db*
sing-box audit start
sing-box audit status
```

确认恢复成功后再删除 `/var/lib/sing-box-audit.before-restore`。如果需要恢复原访问令牌，
可在停止服务后恢复配置文件并保持 `0600` 权限；否则保留目标服务器新生成的配置和令牌即可。

### 8.4 更新和重装的区别

- `sing-box update.sh`：校验后更新脚本，保留审计配置和数据库；运行中的审计服务会重启并检查健康接口，失败时尝试恢复原脚本，已停止的服务保持停止。
- `sing-box update core`：更新并重启核心；审计服务识别计数器回退并继续累计。
- `sing-box audit disable`：停止并取消开机启动，但保留配置和数据库。
- `sing-box audit uninstall`：确认后删除审计服务、配置和全部数据库。
- `sing-box reinstall`：执行完整卸载再安装，会删除审计数据；运行前必须先备份。

## 9. API 调试

除健康检查外，审计 API 都需要 Bearer 令牌。调试时可从 root-only 配置文件读取令牌：

```bash
AUDIT_TOKEN=$(jq -r '.web_token' /etc/sing-box/audit/config.json)
curl -H "Authorization: Bearer $AUDIT_TOKEN" \
    'http://127.0.0.1:9091/api/summary?range=24h'
unset AUDIT_TOKEN
```

常用只读接口：

| 接口 | 用途 |
| --- | --- |
| `/api/health` | 服务健康、版本和页面刷新间隔，不需要令牌 |
| `/api/summary?range=24h` | 汇总、速率、连接数和采集状态 |
| `/api/timeseries?range=24h` | 流量趋势 |
| `/api/top-destinations?range=24h` | 热门目标 |
| `/api/activity?range=24h&timezone_offset=-480` | 按浏览器时区汇总的星期/小时访问热力 |
| `/api/traffic-flow?range=24h` | 来源、配置、路由和目标之间的流量路径 |
| `/api/config-usage?range=24h&page=1&limit=50` | 按配置文件聚合的区间用量 |
| `/api/client-usage?range=24h&page=1&limit=50` | 按 IP、配置文件和 UUID/用户聚合的区间用量 |
| `/api/connections?range=24h&page=1&limit=50` | 连接记录 |
| `/api/export?format=csv&range=24h` | 导出连接记录 |
| `/api/usage-export?format=csv&range=24h` | 导出 IP / 配置汇总用量 |
| `/api/config-usage-export?format=csv&range=24h` | 导出配置文件汇总用量 |

`range` 支持 `1h`、`6h`、`24h`、`7d`、`30d` 和 `all`。
所有带时间范围的接口也支持同时传入 `start` 和 `end`，值可以是 Unix 秒级时间戳或
ISO 8601 时间；两者必须同时出现，且 `start` 不得晚于 `end`。例如：

```bash
curl -H "Authorization: Bearer $AUDIT_TOKEN" \
    'http://127.0.0.1:9091/api/client-usage?start=2026-08-01T00:00:00Z&end=2026-08-02T00:00:00Z'
```

`traffic-flow` 读取 5 分钟路径采样表，按所选时间窗口汇总其中记录的上传/下载增量，适合观察
主要路径；需要严格按采样区间核算流量时，应使用配置汇总或 IP / 配置汇总接口。

可缓存的只读查询接口（`/api/summary`、`/api/timeseries`、`/api/activity`、
`/api/top-destinations`、`/api/traffic-flow`、`/api/options`、`/api/client-usage`、
`/api/config-usage`、`/api/connections`）会返回弱 `ETag: W/"..."` 与
`Cache-Control: no-cache, private`；客户端携带 `If-None-Match` 且内容未变化时返回
`304 Not Modified`。导出接口（`/api/export`、`/api/usage-export`、`/api/config-usage-export`）
采用分批流式 `Transfer-Encoding: chunked` 输出（HTTP/1.0 自动关闭连接），并支持 `Accept-Encoding: gzip`。

## 10. 日志与故障排查

### 10.1 服务无法启动

systemd：

```bash
systemctl status sing-box-audit --no-pager
journalctl -u sing-box-audit -n 100 --no-pager
```

OpenRC：

```bash
rc-service sing-box-audit status
tail -n 100 /var/log/sing-box/audit-error.log
```

验证审计配置：

```bash
python3 /etc/sing-box/sh/src/audit/server.py \
    --config /etc/sing-box/audit/config.json --check
```

检查 Python SQLite：

```bash
python3 -c 'import sqlite3; print(sqlite3.sqlite_version)'
```

### 10.2 页面打不开

```bash
sing-box audit status
ss -lntp | grep 9091
curl http://127.0.0.1:9091/api/health
```

- 本机健康检查成功、远程浏览器失败：检查 SSH 转发、反向代理、防火墙和安全组。
- 使用 SSH 转发时，浏览器应访问本机 `127.0.0.1`，不是服务器公网 IP。
- 修改过端口时，确认 SSH 转发、反向代理和访问 URL 使用相同端口。

### 10.3 页面提示令牌无效或返回 401

```bash
sing-box audit token
```

重新输入完整令牌。令牌区分大小写，不能包含终端颜色控制字符。如果刚执行过
`sing-box audit set token reset`，旧标签页中的令牌立即失效，关闭页面并重新登录。

### 10.4 前端正常但数据采集异常

```bash
sing-box audit status
sing-box status
journalctl -u sing-box -n 100 --no-pager
```

查看 sing-box Clash API 配置：

```bash
jq '.experimental.clash_api' /etc/sing-box/config.json
```

检查完整 sing-box 配置：

```bash
sing-box check -c /etc/sing-box/config.json -C /etc/sing-box/conf
```

常见原因：

- sing-box 主服务未运行。
- Clash API 监听地址或密钥被手动修改，但审计配置没有同步。
- 端口被其他程序占用。
- 当前 sing-box 核心未包含 Clash API 支持。

如手动改过核心 API，建议先备份审计数据库，再执行
`sing-box audit uninstall -y` 和 `sing-box audit enable` 重新生成一致的配置。

### 10.5 流量总计与连接明细合计不一致

这是可能出现的正常现象：

- 总流量来自 sing-box 核心累计计数，包含采集期间的全部字节。
- 配置汇总、IP / 配置用量与连接明细来自每秒活动连接采样，极短连接可能在两次采样之间完成。
- 配置汇总和 IP / 配置用量按每次采集之间的连接字节增量归属时间，长连接不会把时间段外的累计值算入。
- 无法识别来源 IP 或配置身份的流量仍会进入总流量，但只能在汇总表中显示为未知或未识别。

做整机容量统计时以页面总流量和趋势为准；比较各配置时使用配置汇总；调查具体 IP、配置
或 UUID 时使用 IP / 配置用量及其汇总导出；调查单条连接时使用连接明细与连接导出。

### 10.6 数据库持续增长

```bash
du -h /var/lib/sing-box-audit/audit.db*
sing-box audit set retention 30
sing-box audit purge 30
```

SQLite 删除旧行后文件尺寸不一定立即缩小，但已删除空间会被后续记录复用。不要在服务
运行时直接删除 `audit.db-wal` 或 `audit.db-shm`。

### 10.7 页面偶尔提示连接失败或采集异常

右上角和右下角是两个不同的状态，先区分再排查：

| 位置 | 提示 | 含义 |
| --- | --- | --- |
| 右上角 | 采集异常 | 浏览器能访问审计服务，但审计服务读不到 sing-box 的 Clash API |
| 右上角 | 服务异常 | 浏览器请求审计服务失败，页面顶部鼠标悬停可看到具体原因 |
| 右下角 | 无法连接审计服务 | 请求没有拿到响应：服务正在重启、SSH 转发或反向代理中断 |
| 右下角 | 请求失败 (500) | 服务端内部错误，`journalctl` 中同时会有 `请求处理失败` 与 traceback |

排查命令：

```bash
sing-box audit status
curl -s http://127.0.0.1:9091/api/health
journalctl -u sing-box-audit -n 200 --no-pager
```

- 出现 `请求处理失败` 与 traceback：这是服务端内部错误，日志中的异常类型和位置就是原因；
  反馈问题时请一并提供。
- 只有 unit 启动或停止记录、没有 traceback：服务在重启。`sing-box audit set`、
  `audit enable` 以及脚本或核心更新都会重启审计服务，期间页面提示属于预期现象。
- `collector_connected` 为 `false` 且 `collector_failures` 持续增长：问题在
  sing-box 侧，按 10.4 排查；连续失败时重试间隔最多退避到 15 秒，成功一次即恢复。
- `sing-box audit purge` 会与正在运行的服务同时写入同一个数据库，可能让采集短暂失败并
  显示采集异常，建议改在流量低谷执行。

V1.3.0 起，服务端异常会返回 JSON 错误而不是直接断开连接，仪表盘因此不再出现浏览器原生的
`Failed to fetch`；同时服务端使用 HTTP/1.1 keep-alive 并扩大了连接队列，页面轮询也不会
再叠加并发请求。如果升级后仍看到 `Failed to fetch`，请确认为 10.2 中的转发或代理问题。

### 10.8 审计服务 CPU 占用较高

CPU 主要花在两个地方，先看日志再决定调哪个：

- **采集线程**：默认每秒读取一次 Clash API，并按活动连接数写入增量。开销与并发连接数
  成正比，空闲时几乎可以忽略。放慢采集间隔即可降低：
  `sing-box audit set interval 5`。
- **仪表盘聚合**：页面每次刷新都会按当前时间范围重新聚合。开销与所选范围覆盖的数据量
  成正比，24 小时通常很轻，7 天、30 天和「全部」会明显变大。

从 V1.3.5 起，仪表盘默认 15 秒刷新一次（旧版本是 5 秒），标签页切到后台后完全停止刷新，
切回时立即补一轮；相同查询在 3 秒内由服务直接复用上次结果，多个标签页或反复切换时间范围
不会重复扫描。服务在空闲（无连接且无流量）时自动把采集放慢到 5 秒。这几项默认值都可以在
配置里调整：

```bash
sing-box audit set refresh 30   # 页面刷新间隔, 5–3600 秒
sing-box audit set idle 10      # 空闲采集间隔, 0–60 秒, 0 表示不降频
sing-box audit set interval 3   # 有流量时的采集间隔, 1–60 秒
```

配置里的 `cache_seconds`（默认 `3`，`0` 表示关闭）控制响应缓存基准窗口（开启后按时间范围自动分层：
`1h` 用 `cache_seconds`、`6h` 至少 `5` 秒、`24h` 至少 `10` 秒、`7d` 至少 `30` 秒、`30d`/`all` 至少 `60` 秒、
已结束的历史自定义区间至少 `300` 秒，并做并发 single-flight 合并与预压缩缓存），可按需在
`/etc/sing-box/audit/config.json` 中手动调整。此外支持以下可选高级配置项（缺省时使用安全默认值）：

| 配置项 | 允许范围 / 取值 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `flush_interval` | `0`–`30`（秒） | `0` | 采集增量内存缓冲刷盘间隔，`0` 表示每次轮询立即落盘；`>0` 时按间隔或缓冲满 `2000` 条刷盘，退出/清理前自动刷盘 |
| `sqlite_mmap_mb` | `0`–`1024`（MiB） | `256` | SQLite 内存映射上限，`0` 表示禁用 `mmap`（低内存 VPS 建议 `64`） |
| `sqlite_cache_mb` | `2`–`256`（MiB） | `16` | 写连接显式页缓存上限 |
| `sqlite_reader_cache_mb` | `1`–`128`（MiB） | `8` | 池化只读连接单连接页缓存上限 |
| `sqlite_read_slots` | `1`–`32` | `6` | 并发只读连接池容量，超限时返回 `503` 与 `Retry-After` |
| `sqlite_temp_store` | `"memory"` / `"file"` | `"memory"` | SQLite 临时排序/分组 B-tree 存放位置（低内存 VPS 建议 `"file"`） |
| `trusted_proxies` | 字符串数组（IP/CIDR） | `[]` | 受信任反向代理来源列表（也可通过 `sing-box audit set trusted-proxies 127.0.0.1,::1` 设置）；仅当直连来源命中该列表时，鉴权限流才从 `X-Forwarded-For` 取右起首个非可信 IP |
| `max_connections` | `4`–`256` | `64` | HTTP 服务最大并发连接数 |
| `auth_rate_limit_max_failures` | `1`–`1000` | `10` | 60 秒窗口内鉴权失败上限 |
| `auth_rate_limit_lockout` | `1`–`3600`（秒） | `60` | 触发鉴权限流后的锁定时长 |

`sing-box audit status` 会显示当前生效的采集间隔、空闲间隔和页面刷新间隔。

如果仍然偏高，按下面的顺序继续排查：

1. 确认页面确实没有留在前台长期刷新；关闭页面不会停止采集，所以后台标签页和常驻的
   仪表盘窗口是最容易被忽略的来源。
2. 选择较短的时间范围，或处理完问题后关闭页面。
3. 日志里长期出现 `config-usage`、`client-usage` 或 `traffic-flow`，说明所选范围里的历史
   记录已经很多：可以缩短保留天数（`sing-box audit set retention 30`）并在流量低谷执行
   `sing-box audit purge 30` 回收旧数据。

从 V1.3.2 起，处理时间达到 1 秒的请求会连同地址写入服务日志，可以直接确认是哪个接口在
消耗 CPU：

```bash
journalctl -u sing-box-audit -n 200 --no-pager | grep 慢请求
# OpenRC
grep 慢请求 /var/log/sing-box/audit-error.log
```

服务会为 SQLite 启用内存映射读取（最多 256 MB；无法映射的环境改用 32 MB 页缓存）。这些
页属于操作系统页缓存，可以随时回收，因此 `ps` 或 `systemctl status` 里显示的内存偏高
并不代表它挤占了 sing-box 的内存；数据库越大，这个设置对聚合查询的提速越明显。

V1.3.2 起，采集轮询只重写发生变化的列，连接列表按索引直接取当前页（不再对整个时间范围
排序），配置目录只在文件变化后重新读取，数据库读取默认走内存映射。V1.3.1 起，热门目标
改为按 5 分钟聚合。

V1.3.3 起，每个仪表盘请求使用自己的只读连接，因此查询之间、查询与采集之间不再互相排队
（WAL 本来就支持一写多读）；同时并发读取有上限，服务忙不过来时接口会直接返回 503
`审计服务繁忙`，而不是把请求堆在队列里。流量路径图改为读 5 分钟路径采样表，启动日志里的
`慢请求` 仍是定位慢接口的第一手线索。

V1.3.4 起，配置里的令牌为空时不再当作「无需验证」：服务会拒绝启动并写入错误日志，而不是把
审计数据（来源 IP、UUID 用户、访问域名）匿名暴露给任何能连上监听端口的客户端。

V1.3.5 起，页面刷新间隔改由服务下发（`/api/health` 的 `refresh_interval`，默认 15 秒），
后台标签页不再刷新，相同查询在 `cache_seconds` 内复用服务端结果；采集线程在没有连接也没有
流量时降到 `idle_interval`（默认 5 秒）。空闲降频只影响连接明细：总流量按累计计数差值记账，
跳过的时间照常计入，只有在空闲窗口内建立并结束的连接可能不出现在明细里，需要完整明细时把
`idle_interval` 设为 0。

## 11. 禁用与卸载

停止采集并取消开机启动，但保留历史数据：

```bash
sing-box audit disable
```

重新启用：

```bash
sing-box audit enable
```

彻底卸载并删除配置、令牌和全部历史数据：

```bash
sing-box audit uninstall
```

非交互式确认：

```bash
sing-box audit uninstall -y
```

彻底卸载不可撤销。需要保留审计记录时，请先按照“备份与恢复”一节备份数据库。

## 12. 参考资料

- [sing-box 官方 Clash API 配置](https://sing-box.sagernet.org/configuration/experimental/clash-api/)
- [sing-box 官方配置与检查命令](https://sing-box.sagernet.org/configuration/)
