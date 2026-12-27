#!/bin/bash
# ==============================================================
# core.sh — sing-box 内核管理模块
#   bash core.sh install          安装最新 stable（默认）
#   bash core.sh install <ver>    安装指定版本（如 1.14.1）
#   bash core.sh install <ver> pre 安装 pre-release（如 1.15.0-alpha.6）
#   bash core.sh update           更新（已最新则跳过）
#   bash core.sh status           当前/最新版本
#   bash core.sh uninstall        卸载
# 所有操作事务化：备份 → 下载校验 → 新内核对现有配置 check → 替换 → 失败回滚
# ==============================================================
set -o pipefail

SB_ROOT="${SB_ROOT:-/root/catmi/sing-box}"
SB_CONFIG_DIR="${SB_CONFIG_DIR:-$SB_ROOT/config}"
SB_BIN="${SB_BIN:-$SB_ROOT/sing-box}"
SB_SERVICE="${SB_SERVICE:-sing-box}"
SB_OUT_DIR="${SB_OUT_DIR:-$SB_ROOT/out}"
SB_REPO_API="${SB_REPO_API:-https://api.github.com/repos/SagerNet/sing-box}"
# naive 出站靠与二进制同目录的 libcronet.so (运行时 dlopen), 不是构建标签。
# 下载/更新/回退必须让它与二进制同版本同步, 否则 naive 产物报
# "cronet: library not found" 或加载到旧版库。
SB_LIBCRONET="${SB_LIBCRONET:-$(dirname "$SB_BIN")/libcronet.so}"

RED="\e[31m"; GREEN="\e[32m"; YELLOW="\e[33m"; CYAN="\e[96m"; MAGENTA="\e[95m"; BOLD="\e[1m"; RESET="\e[0m" # shellcheck disable=SC2034
print_info()  { printf "${CYAN}[Info]${RESET} %s\n" "$1" >&2; }
print_ok()    { printf "${GREEN}[OK]${RESET} %s\n" "$1" >&2; }
print_warn()  { printf "${YELLOW}[Warn]${RESET} %s\n" "$1" >&2; }
print_error() { printf "${RED}[Error]${RESET} %s\n" "$1" >&2; }

# ---- 平台检测 ----
sb_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        *) echo "" ;;
    esac
}

# ---- 版本工具 ----
sb_current_version() { "$SB_BIN" version 2>/dev/null | awk 'NR==1' | awk '{print $3}'; }

sb_latest_version() {
    local v
    v=$(curl -s --max-time 10 "$SB_REPO_API/releases/latest" | jq -r '.tag_name // empty' | sed 's/^v//')
    # fallback: GitHub API rate-limited (403) -> resolve tag from releases/latest redirect target
    if [[ -z "$v" ]]; then
        v=$(curl -sIL --max-time 15 -o /dev/null -w '%{url_effective}' https://github.com/SagerNet/sing-box/releases/latest 2>/dev/null | sed -E -n 's|.*/tag/v([0-9][^/]*)$|\1|p')
    fi
    echo "$v"
}

sb_latest_pre() { # 最新（含 pre-release）—— 仅 --pre 用
    curl -s --max-time 10 "$SB_REPO_API/releases?per_page=15" | jq -r '.[].tag_name' | sed 's/^v//' | awk 'NR==1'
}

core_status() {
    local cur latest
    cur=$(sb_current_version 2>/dev/null)
    if [[ -z "$cur" ]]; then
        print_error "当前版本: 未安装 (未找到可执行的 $SB_BIN)"
        return 1
    fi
    print_info "当前版本:   $cur"
    latest=$(sb_latest_version 2>/dev/null)
    if [[ -z "$latest" ]]; then
        # 查询为空绝不能误报"已是最新" —— 那会让自动化以为无需更新。
        print_error "最新 stable: 查询失败 (网络/API), 无法判断是否最新"
        return 1
    fi
    print_info "最新 stable: $latest"
    if [[ "$cur" == "$latest" ]]; then
        print_ok "已与最新 stable 一致"
    else
        print_warn "有新稳定版可用（core.sh update 手动更新）"
    fi
    return 0
}

# ---- 下载 + 校验 + 安装（事务）----
download_singbox() { # download_singbox <version> <tmpdir>
    local ver="$1" tmp="$2" arch
    arch=$(sb_arch)
    if [[ -z "$arch" ]]; then print_error "不支持的架构: $(uname -m)"; return 1; fi
    local url="https://github.com/SagerNet/sing-box/releases/download/v${ver}/sing-box-${ver}-linux-${arch}.tar.gz"
    print_info "下载: $url"
    curl -fL --max-time 300 -o "$tmp/sb.tar.gz" "$url" || { print_error "下载失败"; return 1; }
    tar -xzf "$tmp/sb.tar.gz" -C "$tmp" || { print_error "解压失败"; return 1; }
    [[ -x "$tmp/sing-box-${ver}-linux-${arch}/sing-box" ]] || { print_error "包内未找到 sing-box 二进制"; return 1; }
    mv "$tmp/sing-box-${ver}-linux-${arch}/sing-box" "$tmp/sing-box-new"
    # libcronet.so 必须与二进制同目录保留 (naive 出站 dlopen 它);
    # 放在 $tmp 根下与 sing-box-new 相邻, 预检 check 时也能加载到。
    if [[ -f "$tmp/sing-box-${ver}-linux-${arch}/libcronet.so" ]]; then
        mv "$tmp/sing-box-${ver}-linux-${arch}/libcronet.so" "$tmp/libcronet.so"
        print_info "包内含 libcronet.so, 将与二进制同目录安装"
    else
        print_warn "包内无 libcronet.so: naive 客户端产物将不可用 (服务端入站不受影响)"
    fi
    return 0
}

do_install() { # do_install <version>
    local ver="$1" tmp bak="" bak_lib="" was_active=0
    [[ -n "$ver" ]] || { print_error "缺少版本号"; return 1; }
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' RETURN
    download_singbox "$ver" "$tmp" || return 1

    mkdir -p "$SB_ROOT" "$SB_CONFIG_DIR" "$SB_OUT_DIR" "$(dirname "$SB_BIN")"
    chmod +x "$tmp/sing-box-new"

    # 新内核对现有配置 check（若已有配置）
    if ls "$SB_CONFIG_DIR"/*.json >/dev/null 2>&1; then
        local out
        out=$("$tmp/sing-box-new" check -D "$SB_ROOT" -C "$SB_CONFIG_DIR" 2>&1) || {
            print_error "新内核无法加载现有配置，已取消安装 $ver："
            echo "$out" | tail -10 >&2
            return 1
        }
        print_ok "新内核 $ver 可正常加载现有配置"
    fi

    systemctl is-active "$SB_SERVICE" >/dev/null 2>&1 && was_active=1
    if [[ -f "$SB_BIN" ]]; then
        bak="$SB_ROOT/.sing-box.$(date +%s).bak"
        mv "$SB_BIN" "$bak"
    fi
    if [[ -f "$SB_LIBCRONET" ]]; then
        bak_lib="$SB_ROOT/.libcronet.$(date +%s).bak"
        mv "$SB_LIBCRONET" "$bak_lib"
    fi
    mv "$tmp/sing-box-new" "$SB_BIN"
    chmod 755 "$SB_BIN"
    # lib 与二进制同步: 新包有就装新包的, 没有就不留旧版库冒充。
    if [[ -f "$tmp/libcronet.so" ]]; then
        mv "$tmp/libcronet.so" "$SB_LIBCRONET"
        chmod 755 "$SB_LIBCRONET"
    fi
    rollback_install() {
        systemctl stop "$SB_SERVICE" 2>/dev/null || true
        rm -f "$SB_BIN" "$SB_LIBCRONET"
        [[ -n "$bak" ]] && mv "$bak" "$SB_BIN"
        [[ -n "$bak_lib" ]] && mv "$bak_lib" "$SB_LIBCRONET"
        if (( was_active )); then
            systemctl start "$SB_SERVICE" 2>/dev/null || true
            sleep 1
            systemctl is-active "$SB_SERVICE" >/dev/null 2>&1 \
                && print_ok "已回滚旧内核+libcronet, 服务恢复运行" \
                || print_error "回滚后服务仍异常, 请手工检查 journalctl -u $SB_SERVICE"
        fi
    }
    if ! "$SB_BIN" version >/dev/null 2>&1; then
        print_error "新二进制无法执行，已回滚旧内核+libcronet"
        rollback_install
        return 1
    fi
    # 原来在跑就必须 restart 并验活: 只换文件不重启, 运行的还是旧进程,
    # 却报"安装完成"是假成功; 验活失败回滚旧 bin+lib。
    if (( was_active )); then
        systemctl restart "$SB_SERVICE" 2>/dev/null || true
        sleep 1
        if ! systemctl is-active "$SB_SERVICE" >/dev/null 2>&1; then
            print_error "新内核 $ver 重启后未进入 active, 回滚旧内核+libcronet"
            journalctl -u "$SB_SERVICE" -n 10 --no-pager 2>/dev/null | tail -10 >&2
            rollback_install
            return 1
        fi
        print_ok "服务已重启并验活 (active)"
    fi
    [[ -n "$bak" ]] && rm -f "$bak"
    [[ -n "$bak_lib" ]] && rm -f "$bak_lib"
    print_ok "sing-box $ver 安装完成 → $SB_BIN"
    if [[ -z "$(ls "$SB_CONFIG_DIR"/*.json 2>/dev/null)" ]]; then
        print_warn "首次安装：回到主菜单执行『初始化基础配置』生成 00-log.json 等"
    fi
    return 0
}

# ---- service 安装（仅一次骨架）----
install_service() {
    cat > "/etc/systemd/system/$SB_SERVICE.service" <<EOF
[Unit]
Description=sing-box unified service (sb-panel)
After=network.target

[Service]
ExecStart=$SB_BIN -D $SB_ROOT -C $SB_CONFIG_DIR run
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable "$SB_SERVICE" >/dev/null 2>&1
    print_ok "systemd 服务已安装: /etc/systemd/system/$SB_SERVICE.service (单 service 管理整个配置目录)"
}

# ---- 更新（检测最新，已是最新则跳过）----
do_update() {
    local cur latest
    cur=$(sb_current_version 2>/dev/null)
    latest=$(sb_latest_version)
    if [[ -z "$latest" ]]; then print_error "无法查询最新版本（网络/API）"; return 1; fi
    if [[ "$cur" == "$latest" ]]; then
        print_ok "当前已是最新 stable ($cur)，无需更新"
        return 0
    fi
    print_info "当前 $cur → 最新 $latest，开始更新"
    local tmp
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' RETURN
    download_singbox "$latest" "$tmp" || return 1
    chmod +x "$tmp/sing-box-new"

    # 备份 (二进制 + libcronet.so 一起, 回退必须成对)
    if [[ -f "$SB_BIN" ]]; then cp -a "$SB_BIN" "$tmp/sing-box-old"; fi
    if [[ -f "$SB_LIBCRONET" ]]; then cp -a "$SB_LIBCRONET" "$tmp/libcronet-old.so"; fi

    # 新内核配置检查
    if ls "$SB_CONFIG_DIR"/*.json >/dev/null 2>&1; then
        local out
        out=$("$tmp/sing-box-new" check -D "$SB_ROOT" -C "$SB_CONFIG_DIR" 2>&1) || {
            print_error "新内核无法加载当前配置，已取消更新（现网未动）:"
            echo "$out" | tail -10 >&2
            return 1
        }
        print_ok "预检通过：新内核可加载现有配置"
    fi

    local was_active=0
    systemctl is-active "$SB_SERVICE" >/dev/null 2>&1 && was_active=1
    (( was_active )) && { systemctl stop "$SB_SERVICE" 2>/dev/null || true; }
    mv "$SB_BIN" "$SB_BIN.old.$$" 2>/dev/null || true
    [[ -f "$SB_LIBCRONET" ]] && mv "$SB_LIBCRONET" "$SB_LIBCRONET.old.$$" 2>/dev/null || true
    mv "$tmp/sing-box-new" "$SB_BIN"; chmod 755 "$SB_BIN"
    # lib 与二进制同步: 新包有 libcronet.so 就装它, 没有就不留旧库。
    if [[ -f "$tmp/libcronet.so" ]]; then
        mv "$tmp/libcronet.so" "$SB_LIBCRONET"; chmod 755 "$SB_LIBCRONET"
    fi
    if ! "$SB_BIN" version >/dev/null 2>&1; then
        print_error "新二进制无法执行，回滚到 $cur"
        rm -f "$SB_BIN" "$SB_LIBCRONET"
        mv "$SB_BIN.old.$$" "$SB_BIN" 2>/dev/null || true
        [[ -f "$SB_LIBCRONET.old.$$" ]] && mv "$SB_LIBCRONET.old.$$" "$SB_LIBCRONET"
        (( was_active )) && { systemctl start "$SB_SERVICE" 2>/dev/null || true; }
        return 1
    fi
    if (( ! was_active )); then
        rm -f "$SB_BIN.old.$$" "$SB_LIBCRONET.old.$$"
        print_ok "更新完成: $cur → $latest (服务原本未运行, 未擅自启动)"
        return 0
    fi
    systemctl start "$SB_SERVICE" 2>/dev/null || true
    sleep 1
    if systemctl is-active "$SB_SERVICE" >/dev/null 2>&1; then
        rm -f "$SB_BIN.old.$$" "$SB_LIBCRONET.old.$$"
        print_ok "更新完成: $cur → $latest"
    else
        print_error "新版本启动失败，回滚到 $cur (旧内核+libcronet 成对恢复)"
        journalctl -u "$SB_SERVICE" -n 10 --no-pager | tail -10 >&2
        systemctl stop "$SB_SERVICE" 2>/dev/null || true
        rm -f "$SB_BIN" "$SB_LIBCRONET"
        mv "$SB_BIN.old.$$" "$SB_BIN" 2>/dev/null || true
        [[ -f "$SB_LIBCRONET.old.$$" ]] && mv "$SB_LIBCRONET.old.$$" "$SB_LIBCRONET"
        systemctl start "$SB_SERVICE" 2>/dev/null || true
        sleep 1
        systemctl is-active "$SB_SERVICE" >/dev/null 2>&1 \
            && print_ok "已回滚，服务恢复运行 (旧版本 $cur)" \
            || print_error "回滚后服务仍异常，请手工检查 journalctl -u $SB_SERVICE"
        return 1
    fi
}

do_uninstall() {
    print_warn "将停止并卸载 sing-box 内核与 service（保留配置目录）"
      # 明确说清这一步**不**做什么 —— 之前只提示"保留配置", 用户容易以为
      # 已经卸载干净, 结果留下: 分享服务仍在跑 (且指向已删的内核, 成悬空服务)、
      # 全部节点/分享链接/产物都还在, 端口还占着。
      echo "" >&2
      print_info "本步骤**不会**删除:"
      print_info "  - $SB_ROOT/config  (全部节点配置)"
      print_info "  - $SB_ROOT/out     (客户端产物 / 分享链接)"
      print_info "  - $SB_ROOT/cert    (自签证书)"
      print_info "  - 公共分享服务 proxy-share-service (M/SB/X 共用, 本步骤不动它)"
      print_info "    —— 但内核已删, 已有分享链接会失效, 需要另行在面板里吊销"
      echo "" >&2
      print_info "要彻底清空请回到本菜单选 7) 完整卸载面板"
    read -r -p "确认? [y/N]: " yn
    [[ "$yn" =~ ^[yY] ]] || return 0
    systemctl stop "$SB_SERVICE" 2>/dev/null || true
    systemctl disable "$SB_SERVICE" 2>/dev/null || true
    rm -f "/etc/systemd/system/$SB_SERVICE.service"
    systemctl daemon-reload
    rm -f "$SB_BIN" "$SB_LIBCRONET"
    print_ok "已卸载内核与 service。配置保留于 $SB_ROOT/config（手动确认后可删除）"
}

# ---- CLI 入口 ----
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    cmd="${1:-status}"
    case "$cmd" in
        install)
            ver="${2:-$(sb_latest_version)}"
            ver="${ver#v}"
            if [[ -z "$ver" ]]; then print_error "无法查询最新版本 (API/网络), 请稍后重试或手动指定: core.sh install 1.12.0"; exit 1; fi
            do_install "$ver" || exit $?
            if [[ ! -f "/etc/systemd/system/$SB_SERVICE.service" ]]; then
                install_service || exit $?
            fi
            ;;
        install-pre)
            ver="$(sb_latest_pre)"
            if [[ -z "$ver" ]]; then print_error "无法查询最新 pre-release 版本 (API/网络)"; exit 1; fi
            do_install "$ver" || exit $?
            [[ -f "/etc/systemd/system/$SB_SERVICE.service" ]] || install_service || exit $?
            ;;
        update)      do_update ;;
        status)      core_status ;;
        service)     install_service ;;
        uninstall)   do_uninstall ;;
        *) echo "用法: core.sh [install [版本]|install-pre|update|status|service|uninstall]" >&2; exit 2 ;;
    esac
    exit $?
fi
