#!/bin/bash
# ==============================================================
# install.sh — SB-Panel 一键入口
#   bash <(curl -Ls https://raw.githubusercontent.com/mi1314cat/sb-panel/main/install.sh)
# 职责: 获取项目 → 初始化 → 立即进入 sing-box.sh 管理面板
#       (所有交互/错误处理都在面板里, 本脚本只做"取码 + 环境 + 交接")
# 交互风格自 mi1314cat/xary-core xray-panel.sh (颜色/回车返回/编号菜单)
# ==============================================================
set -u
REPO="${SB_REPO_URL:-https://github.com/mi1314cat/sb-panel}"
SB_REF="${SB_REF:-main}"
SB_LOCAL_SRC="${SB_LOCAL_SRC:-}"
SRV_ROOT="${SRV_ROOT:-/root/catmi/sing-box}"
# 统一根 /root/catmi/sing-box-client。CLI_ROOT 显式覆盖保留; 仅默认根
# (或显式 SB_CLIENT_MIGRATE_FROM) 才迁移旧 /opt/sb-client 并留软链兼容,
# 隔离安装 (CLI_ROOT=/tmp/...) 绝不搬动/劫持现网旧目录与全局命令/unit。
CLI_ROOT_EXPLICIT=0; [[ -n "${CLI_ROOT:-}" ]] && CLI_ROOT_EXPLICIT=1
CLI_ROOT="${CLI_ROOT:-/root/catmi/sing-box-client}"
OLD_CLI_ROOT="${SB_CLIENT_MIGRATE_FROM:-/opt/sb-client}"
CLI_MIGRATED=0
SRC_DIR="${SRC_DIR:-$SRV_ROOT/src-upstream}"
RED='\033[31m'; GREEN='\033[32m'; YELLOW='\033[33m'; BLUE='\033[36m'; PLAIN='\033[0m'
ARROW='->'
info(){ printf "${BLUE}[INFO] %s${PLAIN}\n" "$*"; }
ok(){   printf "${GREEN}[OK]   %s${PLAIN}\n" "$*"; }
warn(){ printf "${YELLOW}[WARN] %s${PLAIN}\n" "$*"; }
err(){  printf "${RED}[ERROR] %s${PLAIN}\n" "$*" >&2; }
die(){  err "$*"; printf "${RED}请根据上面的原因检查后重试。安装没有完成。${PLAIN}\n" >&2; exit 1; }

# /root 默认 0700: 只给父目录加 o+x (711 穿透、不可列目录),
# 客户端根本身 0700 (含节点凭据/clash 密钥/分发 token)。
ensure_traverse(){
    local d="$1"
    while [[ "$d" == /root || "$d" == /root/* ]]; do
        chmod o+x "$d" 2>/dev/null || true
        [[ "$d" == /root ]] && break
        d="$(dirname "$d")"
    done
}
# 旧客户端目录 -> 新根: 整目录 mv + 旧处留软链。两边都有内容不自动合并。
migrate_client_dir(){
    local old="$OLD_CLI_ROOT" new="$CLI_ROOT"
    [[ "$old" != "$new" ]] || return 0
    if [[ "$CLI_ROOT_EXPLICIT" == 1 && -z "${SB_CLIENT_MIGRATE_FROM:-}" ]]; then
        return 0
    fi
    if [[ -L "$old" ]]; then
        [[ "$(readlink -f "$old" 2>/dev/null)" == "$(readlink -f "$new" 2>/dev/null)" ]] && return 0
        warn "旧客户端路径 $old 是指向别处的软链, 未动它"; return 0
    fi
    if [[ -d "$old" ]]; then
        if [[ -e "$new" && -n "$(ls -A "$new" 2>/dev/null)" ]]; then
            warn "旧客户端 $old 与新 $new 同时存在且新目录非空, 不自动合并; 本次用 $new, 旧数据请人工核对"
            return 0
        fi
        mkdir -p "$(dirname "$new")" || return 1
        rmdir "$new" 2>/dev/null || true
        ok "迁移旧客户端: $old -> $new (旧路径留软链兼容)"
        mv "$old" "$new" || { err "迁移失败: $old -> $new"; return 1; }
        ln -s "$new" "$old" 2>/dev/null || warn "旧路径软链创建失败: $old"
        CLI_MIGRATED=1
    elif [[ ! -e "$old" ]]; then
        # 全新默认安装也留旧路径软链, 老脚本/文档里的 /opt/sb-client 继续可用
        mkdir -p "$new" "$(dirname "$old")" 2>/dev/null || true
        [[ -w "$(dirname "$old")" ]] && ln -s "$new" "$old" 2>/dev/null || true
    fi
    ensure_traverse "$(dirname "$new")"
    return 0
}
# 全局命令软链只在默认根 (或显式 SB_CLIENT_LINK_BIN=1) 时更新;
# 隔离根用 $CLI_ROOT/client.sh 直接跑, 不抢现网 /usr/local/bin/sb-client。
link_client_bin(){
    [[ "$CLI_ROOT_EXPLICIT" == 0 || -n "${SB_CLIENT_LINK_BIN:-}" ]] || return 0
    mkdir -p /usr/local/bin 2>/dev/null || return 0
    ln -sf "$CLI_ROOT/client.sh" /usr/local/bin/sb-client 2>/dev/null || warn "命令软链创建失败: /usr/local/bin/sb-client"
}

# 放行一个端口 (ufw / firewalld / iptables); install.sh 不依赖 lib.sh, 故自带一份
open_port() {
    local port="$1"
    # 登记到 .fw-ports, 供卸载时按清单清理 (不扫全表, 避免误删系统规则)
    if [[ -n "${SRV_ROOT:-}" ]]; then
        mkdir -p "$SRV_ROOT" 2>/dev/null
        grep -qxF "$port" "$SRV_ROOT/.fw-ports" 2>/dev/null || echo "$port" >> "$SRV_ROOT/.fw-ports" 2>/dev/null || true
    fi
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "$port/tcp" >/dev/null 2>&1 || return 1
    elif command -v firewall-cmd >/dev/null && firewall-cmd --state 2>/dev/null | grep -q running; then
        firewall-cmd --zone=public --add-port="$port/tcp" --permanent >/dev/null 2>&1 || return 1
        firewall-cmd --reload >/dev/null 2>&1
    elif command -v iptables >/dev/null; then
        iptables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null \
            || iptables -I INPUT -p tcp --dport "$port" -j ACCEPT
    else
        return 1   # 没有防火墙工具: 不算失败, 但也无法保证对外
    fi
    return 0
}

# 关闭一个端口 (open_port 的逆操作); 只删自己放行的规则, 并从 .fw-ports 注销
close_port() {
    local port="$1" rc=0
    if [[ -n "${SRV_ROOT:-}" && -f "$SRV_ROOT/.fw-ports" ]]; then
        grep -vxF "$port" "$SRV_ROOT/.fw-ports" > "$SRV_ROOT/.fw-ports.tmp" 2>/dev/null \
            && mv "$SRV_ROOT/.fw-ports.tmp" "$SRV_ROOT/.fw-ports" 2>/dev/null \
            || rm -f "$SRV_ROOT/.fw-ports.tmp" 2>/dev/null
    fi
    if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw delete allow "$port/tcp" >/dev/null 2>&1 || rc=1
    elif command -v firewall-cmd >/dev/null && firewall-cmd --state 2>/dev/null | grep -q running; then
        firewall-cmd --zone=public --remove-port="$port/tcp" --permanent >/dev/null 2>&1 || rc=1
        firewall-cmd --reload >/dev/null 2>&1
    elif command -v iptables >/dev/null; then
        while iptables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null; do
            iptables -D INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || { rc=1; break; }
        done
    else
        rc=1
    fi
    return $rc
}


# ---------- 客户端下载代理 ----------
# curl 本身支持 http_proxy/https_proxy, 但很多机器把代理只写在
# /etc/profile.d/ 下, 而非登录 shell (ssh host 'cmd'、面板内执行、定时任务)
# 不加载该文件 —— 结果本机明明开着代理, 内核/UI 下载却走直连直到超时。
#
# 处理原则:
#   1. 用户显式设过 http_proxy/https_proxy -> 原样用, 不干预
#   2. 否则探测本机常见代理端口, 列出可用的让用户选
#   3. 默认是直连; 没探测到任何代理时不打扰用户
#   4. 非交互 (无 TTY, 管道/cron) 不提问, 静默直连
# 只用于客户端安装路径; 服务端不需要, 故不放在 lib.sh。
SB_PROXY_CANDS=()

sb_proxy_scan() { # 探测本机可用 HTTP 代理, 结果放进 SB_PROXY_CANDS
    SB_PROXY_CANDS=()
    [[ -n "${https_proxy:-}${http_proxy:-}" ]] && return 0
    local host port code
    for host in 127.0.0.1 localhost; do
        for port in 7890 7891 7897 10808 10809 8080 8118 1080 1081 20171 33211; do
            (exec 3<>"/dev/tcp/$host/$port") 2>/dev/null || continue
            exec 3<&- 2>/dev/null; exec 3>&- 2>/dev/null
            code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 \
                   --proxy "http://$host:$port" https://github.com/ 2>/dev/null)
            # 1xx~4xx 都算可用 (GitHub 会 3xx 重定向); 000 才是不可用
            [[ "$code" =~ ^[1-4] ]] || continue
            SB_PROXY_CANDS+=("http://$host:$port")
        done
    done
    return 0
}

sb_proxy_apply() { # $1 = 代理地址; 空 = 直连
    if [[ -n "$1" ]]; then
        export http_proxy="$1" https_proxy="$1" all_proxy="$1"
        export no_proxy="127.0.0.1,localhost,::1${no_proxy:+,$no_proxy}"
    fi
}


# 失效代理变量自愈: 历史遗留 http_proxy 指向已停的端口时, curl/git 全走
# 死代理, 一键在第一步就挂 (armbian 实测)。显式设置也要验活: TCP 连不上
# 就摘掉该变量并警告, 回落直连/探测; 连得上原样保留, 不干预用户选择。
sb_proxy_alive() { # $1=代理URL; 解析不出 host:port 时返回 0 (不乱摘)
    local v="$1" hostport host port
    hostport="${v#*://}"; hostport="${hostport%%/*}"; hostport="${hostport##*@}"
    if [[ "$hostport" == \[*\]:* ]]; then
        host="${hostport%%]*}"; host="${host#[}"; port="${hostport##*:}"
    elif [[ "$hostport" == *:* ]]; then
        host="${hostport%:*}"; port="${hostport##*:}"
    else
        host="$hostport"; port=""
        case "$v" in socks*) port=1080 ;; https://*) port=443 ;; *) port=80 ;; esac
    fi
    [[ -n "$host" && "$port" =~ ^[0-9]+$ ]] || return 0
    timeout 2 bash -c "exec 3<>/dev/tcp/$host/$port" 2>/dev/null
}
sb_proxy_sanitize() {
    local var val
    for var in https_proxy http_proxy all_proxy HTTPS_PROXY HTTP_PROXY ALL_PROXY; do
        val="${!var:-}"
        [[ -n "$val" ]] || continue
        if ! sb_proxy_alive "$val"; then
            warn "代理变量 $var=$val 连不上 (失效端口?), 已摘除, 改走直连/探测"
            unset "$var"
        fi
    done
}

sb_pick_proxy() { # 安装时让用户选下载通道; 默认直连
    sb_proxy_sanitize
    # 已显式配置 (且验活通过): 不打扰
    if [[ -n "${https_proxy:-}${http_proxy:-}" ]]; then
        info "下载通道: 环境变量 ${https_proxy:-$http_proxy}"
        return 0
    fi
    sb_proxy_scan
    (( ${#SB_PROXY_CANDS[@]} == 0 )) && return 0   # 没代理 -> 静默直连
    # 非交互: 静默直连
    [[ -n "${SB_NONINTERACTIVE:-}" ]] && return 0
    [[ -t 0 ]] || return 0
    warn "检测到本机可用代理 (内核/UI 将从 GitHub 下载):"
    local i c
    for i in "${!SB_PROXY_CANDS[@]}"; do
        printf "  %d) 使用 %s\n" "$((i+1))" "${SB_PROXY_CANDS[$i]}" >&2
    done
    printf "  0) 不使用代理, 直连 (默认)\n" >&2
    local c=""
    read -r -p "请选择下载通道 [0-${#SB_PROXY_CANDS[@]}, 默认 0]: " c || c=""
    c="${c// /}"
    if [[ "$c" =~ ^[1-9][0-9]*$ ]] && (( c >= 1 && c <= ${#SB_PROXY_CANDS[@]} )); then
        sb_proxy_apply "${SB_PROXY_CANDS[$((c-1))]}"
        ok "下载通道: ${SB_PROXY_CANDS[$((c-1))]}"
    else
        ok "下载通道: 直连"
    fi
    return 0
}

deps_check() {
    local miss=() b
    for b in curl git jq openssl python3 tar; do command -v "$b" >/dev/null 2>&1 || miss+=("$b"); done
    (( ${#miss[@]} > 0 )) || return 0
    info "安装依赖: ${miss[*]}"
    if command -v apt-get >/dev/null; then apt-get update -qq >/dev/null 2>&1; apt-get install -y --no-install-recommends "${miss[@]}" >/dev/null 2>&1
    elif command -v dnf >/dev/null; then dnf install -y "${miss[@]}" >/dev/null 2>&1
    elif command -v apk >/dev/null; then apk add --no-cache "${miss[@]}" >/dev/null 2>&1
    else err "未识别包管理器, 手动安装: ${miss[*]}"; return 1; fi
    ok "依赖就绪"
}

# 静默拉取源码; 失败保留简短真实错误; 返回 10 = "已最新"
fetch() {
    if [[ -n "$SB_LOCAL_SRC" ]]; then
        # 本地源开关: SB_LOCAL_SRC=/path/to/repo 或 install.sh --local /path
        # 离线/测试/未推送版本用本地源码, 不碰 GitHub。
        [[ -f "$SB_LOCAL_SRC/src/conf/lib.sh" && -f "$SB_LOCAL_SRC/src/sing-box.sh" ]]             || die "本地源无效 (缺 src/conf/lib.sh): $SB_LOCAL_SRC"
        info "使用本地源: $SB_LOCAL_SRC"
        mkdir -p "$SRC_DIR" || die "目录创建失败: $SRC_DIR"
        cp -rf "$SB_LOCAL_SRC/src" "$SB_LOCAL_SRC/install.sh" "$SB_LOCAL_SRC/panel.sh" "$SB_LOCAL_SRC/VERSION" "$SRC_DIR/" 2>/dev/null             || die "本地源复制失败"
        ok "Sing-box 管理脚本 (本地源)"
        return 0
    fi
    if [[ -d "$SRC_DIR/.git" ]]; then
        info "更新管理脚本"
        if git -C "$SRC_DIR" fetch -q origin "$SB_REF" 2>/dev/null; then
            if [[ "$(git -C "$SRC_DIR" rev-parse HEAD)" == "$(git -C "$SRC_DIR" rev-parse FETCH_HEAD)" ]]; then
                ok "当前已是最新版本"; return 10
            fi
            git -C "$SRC_DIR" reset -q --hard FETCH_HEAD || die "更新失败"
            ok "管理脚本已更新 ($(git -C "$SRC_DIR" rev-parse --short HEAD))"
            return 0
        else
            die "无法从 GitHub 获取最新脚本 (检查网络)"
        fi
    else
        info "获取 Sing-box 管理脚本"
        git clone -q --depth 1 --branch "$SB_REF" "$REPO" "$SRC_DIR" 2>/dev/null || {
            curl -fsSL --max-time 120 "$REPO/archive/refs/heads/$SB_REF.tar.gz" -o /tmp/sbpanel.tar.gz 2>/dev/null \
                && mkdir -p "$SRC_DIR" \
                && tar -xzf /tmp/sbpanel.tar.gz -C "$SRC_DIR" --strip-components=1 2>/dev/null \
                || die "无法从 GitHub 获取脚本 (请检查网络连接后重试)"
        }
        ok "Sing-box 管理脚本"
    fi
}

# 源码新鲜度校验: 新 install.sh 配旧源码缓存会静默装旧文件
# (armbian 实测 sub_server.py 无 migrate_confdir)。校验不过强制重拉一次, 仍不过 die。
verify_src() {
    grep -q _dedupe_outbounds "$SRC_DIR/src/client/sub_server.py" 2>/dev/null && grep -q "sing-box-client" "$SRC_DIR/src/client/client.sh" 2>/dev/null
}
force_refetch() {
    warn "源码缓存过旧, 强制重新拉取"
    rm -rf "$SRC_DIR"
    git clone -q --depth 1 --branch "$SB_REF" "$REPO" "$SRC_DIR" 2>/dev/null \
      || { curl -fsSL --max-time 120 "https://codeload.github.com/mi1314cat/sb-panel/tar.gz/refs/heads/$SB_REF?ts=$(date +%s)" -o /tmp/sbpanel.tar.gz 2>/dev/null \
           && mkdir -p "$SRC_DIR" \
           && tar -xzf /tmp/sbpanel.tar.gz -C "$SRC_DIR" --strip-components=1 2>/dev/null; } \
      || die "强制拉取失败 (检查网络)"
    verify_src || die "拉取到的源码仍是旧版 (GitHub 缓存/镜像未更新), 请稍后重试"
    ok "源码已强制更新"
}

server_ver() { "$SRV_ROOT/sing-box" version 2>/dev/null | head -1 | awk '{print $3}'; }

config_ok() { SB_ROOT="$SRV_ROOT" bash "$SRV_ROOT/sing-box.sh" check >/dev/null 2>&1; }

status_block() {
    local srvSta=$( [[ -d /run/systemd/system ]] && systemctl is-active sing-box 2>/dev/null|| echo inactive)
    local st="未运行"; [[ "$srvSta" == "active" ]] && st="运行"
    local ver; ver=$(server_ver); [[ -z "$ver" && -f "$CLI_ROOT/core/sing-box" ]] && ver=$("$CLI_ROOT/core/sing-box" version 2>/dev/null|head -1|awk '{print $3}')
    local cn; cn=$(ls "$SRV_ROOT"/config/*.json 2>/dev/null | grep -cv '^-')
    local sver; sver=$(cat "$SRV_ROOT/VERSION" 2>/dev/null | tr -d '[:space:]')
    printf "Sing-box 状态: %s%s%s   内核: %s%s%s   面板: %s%s%s   配置目录: %s   节点数: %s%s\n" \
        "$([[ $st == 运行 ]] && echo "$GREEN" || echo "$RED")" "$st" "$PLAIN" "$GREEN" "${ver:--}" "$PLAIN" \
        "$BLUE" "${sver:--}" "$PLAIN" "$SRV_ROOT" "$GREEN" "${cn:-0}"
    # service 状态行 (参考 xray 风格)
    [[ -d /run/systemd/system ]] && printf "服务(systemd): %s%s%s\n" "$([[ $(systemctl is-enabled sing-box 2>/dev/null) == enabled ]] && echo $GREEN已启用 || echo $YELLOW未启用)" "$PLAIN" ""
}

rsync_files() {
    cp -rf "$SRC_DIR/src/conf/." "$SRV_ROOT/conf/" 2>/dev/null
    cp -f "$SRC_DIR/src/sing-box.sh" "$SRV_ROOT/" 2>/dev/null
    cp -f "$SRC_DIR/panel.sh" "$SRV_ROOT/" 2>/dev/null
    cp -f "$SRC_DIR/VERSION" "$SRV_ROOT/VERSION" 2>/dev/null
    chmod +x "$SRV_ROOT/sing-box.sh" "$SRV_ROOT/panel.sh" "$SRV_ROOT/conf/"*.sh 2>/dev/null
    ok "服务端脚本已热更新"
}

# ==================== 进入面板前的自动更新 ====================
#
# 目标: 每次用 `bash <(curl -Ls .../install.sh)` 进面板时自动比对 GitHub,
#       有新版就静默更新, 不用再手动输 u。
#
# 铁律: **任何情况下都不能把人挡在面板外面**。
#   fetch() 网络失败会 die 直接退出整个脚本 —— 自动更新绝不能走那条路:
#   GitHub 连不上只是"这次没更新成", 用本地版本继续才是对的。所以这里用
#   fetch_soft, 它只返回状态码, 从不退出。
#   状态码: 0=已更新  10=已是最新  2=取不到(网络/仓库)  3=取到了但落地失败
#
fetch_soft() {
    [[ -n "$SB_LOCAL_SRC" ]] && return 10   # 本地源模式不自动更新
    local cur new
    # ---- 版本探针 (VERSION 文件, 内容哈希) ----
    # 老用户 (tarball/无 .git) 以前每次都整包重下, 而且没有"是不是最新"的判据。
    # 现在先取一个几字节的 VERSION 比一下: 相同就 10 (已是最新), 一个文件都不用下。
    local v_cur v_rem
    v_cur=$(cat "$SRV_ROOT/VERSION" 2>/dev/null | tr -d '[:space:]')
    if [[ -n "$v_cur" ]]; then
        v_rem=$(curl -fsSL --max-time 8 "https://raw.githubusercontent.com/mi1314cat/sb-panel/$SB_REF/VERSION" 2>/dev/null | tr -d '[:space:]')
        if [[ -n "$v_rem" && "$v_cur" == "$v_rem" ]]; then
            return 10
        fi
    fi
    if [[ -d "$SRC_DIR/.git" ]]; then
        git -C "$SRC_DIR" fetch -q --depth 1 origin "$SB_REF" 2>/dev/null || return 2
        cur=$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null)
        new=$(git -C "$SRC_DIR" rev-parse FETCH_HEAD 2>/dev/null)
        [[ -z "$cur" || -z "$new" ]] && return 2
        [[ "$cur" == "$new" ]] && return 10
        git -C "$SRC_DIR" reset -q --hard "$new" 2>/dev/null || return 3
        return 0
    fi
    # 没有源码缓存 (tarball 装的老用户): 重新取一份
    git clone -q --depth 1 --branch "$SB_REF" "$REPO" "$SRC_DIR" 2>/dev/null \
      || { curl -fsSL --max-time 90 "$REPO/archive/refs/heads/$SB_REF.tar.gz" -o /tmp/sbpanel.tar.gz 2>/dev/null \
           && mkdir -p "$SRC_DIR" \
           && tar -xzf /tmp/sbpanel.tar.gz -C "$SRC_DIR" --strip-components=1 2>/dev/null; } \
      || return 2
    [[ -f "$SRC_DIR/src/conf/lib.sh" ]] || return 2
    return 0
}

# 备份当前脚本, 供更新失败时回滚。静默更新必须留退路 —— 自动改自己的代码,
# 万一新版有问题, 没有备份就只能靠用户手工抢救了。
backup_scripts() {
    local b="$SRV_ROOT/backup/scripts-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$b" 2>/dev/null || { printf ''; return 1; }
    cp -rf "$SRV_ROOT/conf" "$b/" 2>/dev/null
    cp -f  "$SRV_ROOT/sing-box.sh" "$b/" 2>/dev/null
    printf '%s' "$b"
}

restore_scripts() {
    local b="$1"
    [[ -d "$b" ]] || return 1
    cp -rf "$b/conf/." "$SRV_ROOT/conf/" 2>/dev/null
    cp -f  "$b/sing-box.sh" "$SRV_ROOT/" 2>/dev/null
    chmod +x "$SRV_ROOT/sing-box.sh" "$SRV_ROOT/conf/"*.sh 2>/dev/null
    return 0
}

# 更新后的脚本必须全部能通过语法检查, 否则立刻回滚。
# 语法错误的面板会直接起不来, 而用户此刻正要进面板 —— 那就等于把门锁死了。
scripts_sane() {
    local f
    for f in "$SRV_ROOT"/sing-box.sh "$SRV_ROOT"/conf/*.sh; do
        [[ -f "$f" ]] || continue
        bash -n "$f" 2>/dev/null || return 1
    done
    if [[ -f "$SRV_ROOT/conf/share_client.py" ]]; then
        python3 -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" \
            "$SRV_ROOT/conf/share_client.py" 2>/dev/null || return 1
    fi
    return 0
}

# 自动更新。返回 0=更新了  10=已是最新  其它=没更新成(调用方照常进面板)
auto_update() {
    local rc=0 t0=$SECONDS
    fetch_soft || rc=$?
    case $rc in
        10)
            # VERSION 相同不等于文件是新的: 旧缓存/半成品会让探针恒等、
            # 更新永不触发 (armbian 实测)。新鲜度标记不过就强制重拉修复。
            if [[ -z "$SB_LOCAL_SRC" ]] && ! verify_src; then
                warn "版本标记相同但源码文件过旧, 强制修复"
                if ( force_refetch ) && verify_src; then
                    rsync_files >/dev/null 2>&1
                    scripts_sane && { ok "源码已修复到最新"; return 0; }
                fi
                warn "源码修复未完成, 保留本地版本进面板"
                return 1
            fi
            return 10 ;;
        2)  warn "暂时连不上 GitHub, 这次跳过更新 (不影响使用)"; return 2 ;;
        3)  warn "获取新版时出错, 已保留本地版本"; return 1 ;;
    esac

    local ver; ver=$(git -C "$SRC_DIR" rev-parse --short HEAD 2>/dev/null)
    local bak; bak=$(backup_scripts)
    [[ -n "$bak" ]] || warn "备份目录创建失败, 继续更新 (出问题请手动回滚)"

    rsync_files >/dev/null 2>&1

    if ! scripts_sane; then
        warn "新版脚本没通过语法检查, 已自动回滚"
        restore_scripts "$bak" && ok "已回滚到更新前的版本"
        return 1
    fi

    # 配置检查失败只警告不阻断: 脚本本身没问题, 多半是用户自己的配置需要调整,
    # 进面板后按提示处理即可, 不该为此拦住更新。
    config_ok || warn "配置检查未通过, 脚本已更新; 进面板后按提示排查即可"
    ok "已自动更新到最新版本 (${ver:-未知})  [$((SECONDS - t0))s]"
    [[ -n "$bak" ]] && info "旧版本备份: $bak"
    return 0
}

# server 安装(非交互走一键): 每一步真实验证, 任一失败即停
do_server() {
    info "正在初始化 Sing-box 服务端..."
    mkdir -p "$SRV_ROOT"/{conf,config,out,backup,share/shares} || die "目录创建失败"
    cp -rf "$SRC_DIR/src/conf/." "$SRV_ROOT/conf/" || die "模块复制失败"
    cp -f "$SRC_DIR/src/sing-box.sh" "$SRV_ROOT/" || die "面板复制失败"
    chmod +x "$SRV_ROOT/sing-box.sh" "$SRV_ROOT/conf/"*.sh 2>/dev/null
    ok "项目文件"
    if [[ ! -x "$SRV_ROOT/sing-box" ]]; then
        info "正在安装 Sing-box 内核..."
        ( cd "$SRV_ROOT" && SB_ROOT="$SRV_ROOT" bash conf/core.sh install >/dev/null 2>&1 ) || die "Sing-box 内核下载失败"
        ok "Sing-box 核心 ($("$SRV_ROOT"/sing-box version 2>/dev/null | head -1))"
    fi
    if [[ -d /run/systemd/system ]]; then
        cat > /etc/systemd/system/sing-box.service <<EOF
[Unit]
Description=sing-box unified service (sb-panel)
After=network-online.target
[Service]
Type=simple
ExecStart=$SRV_ROOT/sing-box -D $SRV_ROOT -C $SRV_ROOT/config run
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
        # ★ 不再创建 sing-box-share.service ——
        #   分享的存储与生命周期归**公共基础服务** proxy-share-service
        #   (独立项目), M / SB / X 共用; SB 自己不再跑一个分享端口。
        #
        #   这里只做"检查 → 不存在才装 → 启动"。安装器本身是幂等的:
        #   第一个装的内核把它建好, 后装的探测到健康就直接复用 ——
        #   不会重复安装、不会重新占端口、不会覆盖已有的分享数据。
        #
        #   失败**不能**让安装失败: 分享不是内核的核心功能。
        if [[ -f "$SRV_ROOT/conf/share_client.py" ]]; then
            printf '  %s 公共分享服务: ' "$ARROW"
            _pss_port=$(SHARE_PROVIDER=sing-box python3 "$SRV_ROOT/conf/share_client.py" ensure 2>/dev/null)
            if [[ -n "$_pss_port" ]]; then
                ok "已就绪 (端口 $_pss_port)"
            else
                warn "未就绪 (不影响使用; 面板「分享链接管理」里可重试)"
            fi
        fi
        systemctl daemon-reload
        systemctl enable -q sing-box
        ok "systemd 服务"
    fi
    # 全新安装: 先种下基础配置 (00-log/direct), 保证 check 有内容
    if [[ -z "$(ls "$SRV_ROOT"/config/*.json 2>/dev/null | head -1)" ]]; then
        SB_ROOT="$SRV_ROOT" bash "$SRV_ROOT/sing-box.sh" init >/dev/null 2>&1 || die "基础配置生成失败"
        ok "基础配置"
    fi
    info "正在检查配置..."
    if SB_ROOT="$SRV_ROOT" bash "$SRV_ROOT/sing-box.sh" check >/dev/null 2>&1; then
        ok "配置检查"
    else
        err "Sing-box 配置检查失败, 安装未完成。"
        echo "  原因: $(SB_ROOT="$SRV_ROOT" bash "$SRV_ROOT/sing-box.sh" check 2>&1 | tail -3 | sed 's/^/  /')"
        echo "  请检查: $SRV_ROOT/config/*.json (证书路径/字段), 修复后重新执行本命令"
        exit 1
    fi
    if [[ -d /run/systemd/system ]]; then
        info "正在启动服务..."
        # 用 restart 而不是 start: 老机器上可能已有一个 sing-box 在跑
        # (比如更早的安装指向 /etc/sing-box)。此时 start 是空操作,
        # is-active 依旧为 true, 安装器会误报"服务启动", 但实际运行的
        # 还是旧进程 + 旧配置 —— 新配置里的端口一个都没监听。
        if systemctl restart sing-box && sleep 1 && systemctl is-active sing-box >/dev/null; then
            ok "服务启动"
        else die "sing-box.service 启动失败"; fi
        # ---- 分享服务: 已迁到公共基础服务, 不再有 SB 自己的端口 ----
        #
        # 旧单元 sing-box-share.service (9292) 已废弃: 它的分享服务端把内容
        # 存在本地并自己下发, 现在存储与生命周期归 proxy-share-service。
        # 顺手停用并删掉旧单元, 免得留一个没人用还在跑的端口。
        if [[ -f /etc/systemd/system/sing-box-share.service ]]; then
            systemctl disable -q --now sing-box-share >/dev/null 2>&1
            rm -f /etc/systemd/system/sing-box-share.service
            systemctl daemon-reload >/dev/null 2>&1
            close_port 9292 >/dev/null 2>&1
            ok "已停用旧的 sing-box-share.service (分享已迁到公共服务)"
        fi
        if _pss_port=$(SHARE_PROVIDER=sing-box python3 "$SRV_ROOT/conf/share_client.py" ensure 2>/dev/null) \
           && [[ -n "$_pss_port" ]]; then
            # 公共服务的端口由它自己决定(可能因端口回避不是 9443), 防火墙要放行的是它
            if open_port "$_pss_port" >/dev/null 2>&1; then
                ok "公共分享服务 (端口 $_pss_port, 防火墙已放行)"
            else
                warn "公共分享服务在 $_pss_port, 但防火墙放行失败"
                warn "  分享链接仅本机可用; 请手动放行: ufw allow $_pss_port/tcp"
            fi
        else
            warn "公共分享服务未就绪, 分享链接暂不可用 (不影响主面板)"
            warn "  面板「分享链接管理」里可以重试"
        fi
    fi
    echo
    echo "--------------------------------"
    ok "Sing-box 安装完成"
    echo "  版本: $(server_ver)  路径: $SRV_ROOT"
    echo "--------------------------------"
    if [[ -n "${SB_NONINTERACTIVE:-}" ]]; then
        ok "非交互安装完成, 不进入面板 (退出码 0)"
        return 0
    fi
    read -r -p "按回车进入管理面板..." _
    SB_ROOT="$SRV_ROOT" bash "$SRV_ROOT/sing-box.sh"
}

do_client() {
    migrate_client_dir || die "旧客户端目录迁移失败"
    # 已装机器: 只更新脚本, 绝不碰用户配置 (端口/监听/节点都是用户自己设的)
    local already=0
    [[ -f "$CLI_ROOT/conf/00-mixed.json" ]] && already=1
    if (( already )); then info "更新客户端脚本 ($CLI_ROOT)"; else info "正在初始化 Sing-box 客户端 ($CLI_ROOT)..."; fi
    mkdir -p "$CLI_ROOT"/{conf,core,nodes,share-state,ui} || die "目录创建失败"
    chmod 700 "$CLI_ROOT" "$CLI_ROOT/share-state" 2>/dev/null || true
    cp -f "$SRC_DIR/src/client/client.sh" "$CLI_ROOT/client.sh" || die "复制失败"
    cp -f "$SRC_DIR/VERSION" "$CLI_ROOT/VERSION" 2>/dev/null || true
    chmod +x "$CLI_ROOT/client.sh"
    cmp -s "$SRC_DIR/src/client/client.sh" "$CLI_ROOT/client.sh" || die "客户端脚本替换校验失败"
    link_client_bin
    # 迁移后把配置里写死的旧路径 (external_ui 等) 改指新根; 软链本可兜底,
    # 但生成物应指向真实位置, 免得日后删软链就断。
    if (( CLI_MIGRATED )) || [[ -L "$OLD_CLI_ROOT" ]]; then
        local _f
        for _f in "$CLI_ROOT"/conf/*.json; do
            [[ -f "$_f" ]] || continue
            grep -qF "$OLD_CLI_ROOT" "$_f" 2>/dev/null && sed -i "s|$OLD_CLI_ROOT|$CLI_ROOT|g" "$_f" 2>/dev/null || true
        done
    fi
    # 订阅格式转换器 (base64 / vless:// / mihomo YAML -> sing-box JSON)。
    # 与 client.sh 分开存: 它是给用户机器上的 python3 跑的, 塞进 sb-client
    # 会让那个文件凭空多几百行, 而且没法单独更新。
    mkdir -p "$CLI_ROOT/share-state"
    cp -f "$SRC_DIR/src/client/to_sb.py" "$CLI_ROOT/share-state/to_sb.py" 2>/dev/null || true
    # 配置分发服务: 让局域网其他设备通过 URL 拉取本客户端的完整配置。
    # 缺了它菜单 19 会起不来 —— 单独抽成文件而不是塞进 client.sh, 就是
    # 为了它只有几十行、但需要能单独读单独改。
    cp -f "$SRC_DIR/src/client/sub_server.py" "$CLI_ROOT/share-state/sub_server.py" || die "分发服务复制失败"
    cmp -s "$SRC_DIR/src/client/sub_server.py" "$CLI_ROOT/share-state/sub_server.py" \
        && grep -q _dedupe_outbounds "$CLI_ROOT/share-state/sub_server.py" \
        || die "分发服务文件替换校验失败 (仍是旧版), 请重新运行一键更新"
    chmod +x "$CLI_ROOT/share-state/sub_server.py" 2>/dev/null || true
    # 更新即迁移旧 conf/sub.json 补 default_domain_resolver 并校验;
    # 只换文件不迁移, 旧 route 片段与快照里 resolver 一直是空的。
    if python3 "$CLI_ROOT/share-state/sub_server.py" --migrate \
        --config-dir "$CLI_ROOT/conf" \
        --sub-json "$CLI_ROOT/share-state/sub.json" 2>/dev/null; then
        ok "旧配置迁移 (domain resolver)"
    else
        warn "旧配置迁移未完成, 请手动: python3 $CLI_ROOT/share-state/sub_server.py --migrate --config-dir $CLI_ROOT/conf"
    fi
    # 更新文件不等于更新进程: 分发服务常驻内存跑旧代码, 必须重启,
    # 否则手机拉到的还是旧逻辑 (missing domain resolver 实测)。
    # unit 仍指旧路径时先按新根重写 (软链可兜底, 但 unit 应指向真实位置);
    # 只重写内容引用本客户端目录的 unit, 隔离安装不碰现网 unit。
    if [[ "$CLI_ROOT_EXPLICIT" == 0 || -n "${SB_CLIENT_MIGRATE_FROM:-}" ]]; then
        if [[ -f /etc/systemd/system/sb-client.service ]] \
           && grep -qE "$OLD_CLI_ROOT|$CLI_ROOT" /etc/systemd/system/sb-client.service 2>/dev/null; then
            CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh" service >/dev/null 2>&1 || warn "sb-client unit 路径刷新失败"
        fi
        if [[ -f /etc/systemd/system/sb-client-sub.service ]] \
           && grep -qE "$OLD_CLI_ROOT|$CLI_ROOT" /etc/systemd/system/sb-client-sub.service 2>/dev/null; then
            CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh" sub-service >/dev/null 2>&1 || warn "sb-client-sub unit 路径刷新失败"
        fi
    fi
    if command -v systemctl >/dev/null 2>&1 \
       && systemctl is-active -q sb-client-sub 2>/dev/null; then
        if systemctl restart sb-client-sub 2>/dev/null; then
            ok "配置分发服务已重启 (加载新代码)"
        else
            warn "配置分发服务重启失败, 请手动: systemctl restart sb-client-sub"
        fi
    elif [[ -s "$CLI_ROOT/share-state/sub.pid" ]]; then
        _sp=$(cat "$CLI_ROOT/share-state/sub.pid" 2>/dev/null)
        if [[ "$_sp" =~ ^[0-9]+$ ]] && kill -0 "$_sp" 2>/dev/null \
           && tr '\0' ' ' < "/proc/$_sp/cmdline" 2>/dev/null | grep -q sub_server; then
            kill "$_sp" 2>/dev/null; sleep 1
            warn "旧分发临时进程已停, 请在面板菜单 19 重新启动分发"
        fi
    fi
    ok "项目文件"
    if [[ ! -x "$CLI_ROOT/core/sing-box" ]]; then
        info "正在安装 Sing-box 内核..."
        sb_pick_proxy
        CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh" install >/dev/null 2>&1 || die "Sing-box 内核下载失败"
        ok "Sing-box 核心 ($("$CLI_ROOT/core/sing-box" version 2>/dev/null | head -1))"
    fi
    if (( already )); then
        # 已有配置: 只做 systemd 服务补齐 + 配置校验, 不重新生成 00-mixed/01-clash
        CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh" service >/dev/null 2>&1 || true
        if CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh" check >/dev/null 2>&1; then
            ok "配置检查"
            # 更新+迁移后主服务也要重启: 只换脚本/改 conf, 运行中的
            # sing-box 仍是旧配置 (甚至在崩溃循环), 与分发服务同理。
            # check 已过才重启; 没在跑的不擅自拉起。
            if command -v systemctl >/dev/null 2>&1 \
               && systemctl is-active -q sb-client 2>/dev/null; then
                if systemctl restart sb-client 2>/dev/null \
                   && sleep 1 && systemctl is-active -q sb-client 2>/dev/null; then
                    ok "客户端服务已重启 (加载新配置)"
                else
                    warn "客户端服务重启后未验活, 请手动: systemctl status sb-client"
                fi
            fi
        else
            warn "配置检查未通过 (未做任何修改), 请运行客户端面板 12 查看详情"
        fi
    else
        CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh" init >/dev/null 2>&1 || die "客户端初始化失败"
        ok "基础配置 + 服务已就绪"
    fi
    if [[ -f "$CLI_ROOT/ui/index.html" ]]; then
        ok "Web UI 已存在 (如需更新请用面板: 客户端设置 → Web UI → 重新下载)"
    else
        CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh" install-ui >/dev/null 2>&1 && ok "Web UI (metacubexd)" || warn "UI 下载失败, 可稍后 bash sb-client install-ui"
    fi
    echo
    # 端口从实际配置读取, 不用硬编码 —— 用户可能已经改过端口/监听地址
    local mport mlisten cctrl cport chost mhost lanip
    mport=$(jq -r '.inbounds[]?|select(.type=="mixed")|.listen_port // 2080' "$CLI_ROOT/conf/00-mixed.json" 2>/dev/null); mport="${mport:-2080}"
    mlisten=$(jq -r '.inbounds[]?|select(.type=="mixed")|.listen // "0.0.0.0"' "$CLI_ROOT/conf/00-mixed.json" 2>/dev/null); mlisten="${mlisten:-0.0.0.0}"
    cctrl=$(jq -r '.experimental.clash_api.external_controller // "0.0.0.0:19090"' "$CLI_ROOT/conf/01-clash.json" 2>/dev/null); cctrl="${cctrl:-0.0.0.0:19090}"
    cport="${cctrl##*:}"; chost="${cctrl%:*}"
    lanip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
    # 监听 0.0.0.0 时局域网可达, 显示真实 LAN IP; 监听 127.0.0.1 时只有本机可用
    case "$mlisten" in 0.0.0.0|"::"|"") mhost="${lanip:-127.0.0.1}" ;; *) mhost="127.0.0.1" ;; esac
    case "$chost"  in 0.0.0.0|"::"|"") chost="${lanip:-127.0.0.1}" ;; *) chost="127.0.0.1" ;; esac
    printf "  HTTP/SOCKS: http://%s:%s\n" "$mhost" "$mport"
    printf "  Clash API:  http://%s:%s\n" "$chost" "$cport"
    [[ -f "$CLI_ROOT/ui/index.html" ]] && printf "  Web UI:     http://%s:%s/ui/  (密钥见面板 11 项)\n" "$chost" "$cport"
    echo "--------------------------------"
    ok "客户端安装完成"
    if [[ -n "${SB_NONINTERACTIVE:-}" ]]; then
        ok "非交互安装完成, 不进入面板 (退出码 0)"
        return 0
    fi
    read -r -p "按回车进入管理面板..." _
    CLIENT_ROOT="$CLI_ROOT" bash "$CLI_ROOT/client.sh"
}

# 已装机器重复运行: 不覆盖配置, 交给面板
existing() {
    printf "${GREEN}Sing-box 管理脚本${PLAIN}\n"
    echo "----------------------"
    local srvSta=$(systemctl is-active sing-box 2>/dev/null || echo inactive)
    local col="$RED"; [[ $srvSta == active ]] && col="$GREEN"
    printf "服务状态: %b%s%b\n" "$col" "$srvSta" "$PLAIN"
    printf "版本:     %s\n" "$(server_ver)"
    printf "节点数:   %s\n" "$(ls "$SRV_ROOT"/config/*.json 2>/dev/null | grep -cv '^-')"
    echo "----------------------"
    # 自动比对 GitHub: 有新版就静默更新, 没新版直接进面板。
    # 原来是问 "输入 u 为更新脚本" —— 但更新这件事本来就不该要人记得去做,
    # 你往往就是忘了才连不上某个新功能, 还得专门进一次菜单补更新。
    # 这里不再询问; 失败也不阻断进面板 (见 auto_update 的注释)。
    local rc=0
    auto_update || rc=$?
    [[ $rc -eq 10 ]] && ok "当前已是最新版本"
    echo
    SB_ROOT="$SRV_ROOT" bash "$SRV_ROOT/sing-box.sh"
}

# ---- 参数解析 (必须在"已装 active 直接进面板"之前, 否则参数被忽略) ----
# 用法: install.sh [server|client|1|2|0] [--noninteractive]
#       SB_NONINTERACTIVE=1 install.sh server   (装完退出 0, 不进面板)
MODE=""
_prev=""
for _arg in "$@"; do
    if [[ "$_prev" == "--local" ]]; then SB_LOCAL_SRC="$_arg"; _prev=""; continue; fi
    case "$_arg" in
        --noninteractive) SB_NONINTERACTIVE=1 ;;
        --local) _prev="--local" ;;
        server|client|1|2|0)
            if [[ -n "$MODE" ]]; then err "参数冲突: $MODE 与 $_arg"; exit 2; fi
            MODE="$_arg" ;;
        *) err "未知参数: $_arg (用法: install.sh [server|client] [--noninteractive] [--local <dir>])"; exit 2 ;;
    esac
done
[[ -n "$_prev" ]] && { err "--local 缺少目录参数"; exit 2; }
export SB_LOCAL_SRC
export SB_NONINTERACTIVE="${SB_NONINTERACTIVE:-}"
# 失效代理变量先摘除, 否则下面 auto_update/fetch 的 git/curl 全走死代理
sb_proxy_sanitize
[[ "$MODE" == "0" ]] && exit 0

if [[ -d /run/systemd/system ]] && systemctl is-active sing-box >/dev/null 2>&1 \
   && [[ -x "$SRV_ROOT/sing-box.sh" ]]; then
    # 已装且 active: 没给模式才走"更新+进面板"; 给了 server/client 必须
    # 真执行对应安装/更新, 不能忽略参数直接进面板。
    if [[ -z "$MODE" ]]; then
        if [[ -n "${SB_NONINTERACTIVE:-}" ]]; then
            status_block
            ok "已安装且服务 active, 非交互模式不进入面板"
            exit 0
        fi
        existing; exit $?
    fi
    info "已检测到运行中的 sing-box, 按参数执行: $MODE"
fi

deps_check || exit 1
fetch
frc=$?
if [[ $frc -ne 0 && $frc -ne 10 ]]; then exit 1; fi
[[ -n "$SB_LOCAL_SRC" ]] || verify_src || force_refetch

if [[ -z "$MODE" ]]; then
    if [[ -n "${SB_NONINTERACTIVE:-}" ]]; then
        err "非交互模式必须指定 server 或 client (用法: install.sh server --noninteractive)"
        exit 2
    fi
    clear
    echo -e "${GREEN}sing-box 一键管理${PLAIN}"
    echo "----------------------"
    echo -e "${GREEN}1.${PLAIN} 服务端 (Sing-box 面板 + 内核 + 分享服务)"
    echo -e "${GREEN}2.${PLAIN} 客户端 (LAN HTTP/SOCKS + Web UI)"
    echo -e "${GREEN}0.${PLAIN} 退出"
    echo "----------------------"
    read -r -p "请输入选项 [0-2]: " MODE
fi
case "$MODE" in
    1|server) do_server ;;
    2|client) do_client ;;
    0) exit 0 ;;
    *) err "无效选项 $MODE"; exit 2 ;;
esac
exit $?
