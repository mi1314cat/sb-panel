#!/bin/bash
# ==============================================================
# sing-box.sh — SB-Panel 主入口
# 单内核 + 单 systemd service + 配置目录多文件 + 模块化 conf/*.sh
# 架构与 xary-core (xray-panel.sh) 习惯对齐
# ==============================================================
export TERM=xterm
SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
# 已安装目录（有内核或 config/）直接跑面板时，数据根就是本目录；
# 否则 lib.sh 默认 /root/catmi/sing-box 会让自定义 SRV_ROOT 安装
# 的节点写进默认目录、与 systemd unit 指向的配置脱节。
if [[ -z "${SB_ROOT:-}" && ( -x "$SELF_DIR/sing-box" || -d "$SELF_DIR/config" ) ]]; then
    SB_ROOT="$SELF_DIR"
    export SB_ROOT
fi
SB_LIB="${SB_LIB:-$SELF_DIR/conf/lib.sh}"
[[ -f "$SB_LIB" ]] && source "$SB_LIB"

# ---- 兜底 UI（防 lib 缺失）----
RED="${RED:-\e[31m}"; GREEN="${GREEN:-\e[32m}"; YELLOW="${YELLOW:-\e[33m}"; CYAN="${CYAN:-\e[96m}"; MAGENTA="${MAGENTA:-\e[95m}"; RESET="${RESET:-\e[0m}"

ensure_conf_dir() { mkdir -p "$SELF_DIR/conf"; }

run_module() { # run_module <module.sh-name> [args...]
    local mod="$1"; shift || true
    ensure_conf_dir
    if [[ ! -f "$SELF_DIR/conf/$mod" ]]; then
        bash <(curl -Ls "https://raw.githubusercontent.com/mi1314cat/sb-panel/main/conf/$mod") "$@"
        return $?
    fi
    bash "$SELF_DIR/conf/$mod" "$@"
    return $?
}

# 非交互 CLI (sbcli.py): kernel/config/batch 子命令、node add 带参数、
# 以及任何位置出现 --json/--yes 时, 原样转发并透传退出码。
run_sbcli() {
    if [[ ! -f "$SELF_DIR/conf/sbcli.py" ]]; then
        echo "[Error] 未找到 $SELF_DIR/conf/sbcli.py, 无法执行非交互命令: $*" >&2
        return 1
    fi
    # --json/--yes 是 sbcli 的全局开关, 必须在子命令之前;
    # 用户写在任意位置 (status --json / node add x --yes) 都先提到最前。
    local -a flags=() rest=()
    local a
    for a in "$@"; do
        case "$a" in
            --json|--yes) flags+=("$a") ;;
            *) rest+=("$a") ;;
        esac
    done
    python3 "$SELF_DIR/conf/sbcli.py" "${flags[@]}" "${rest[@]}"
    return $?
}

# ---- 服务管理子菜单 ----
service_menu() {
    while true; do
        print_title "服务管理"
        echo -e "${CYAN}1)${RESET} 启动服务"
        echo -e "${CYAN}2)${RESET} 停止服务"
        echo -e "${CYAN}3)${RESET} 重启服务 (restart)"
        echo -e "${CYAN}4)${RESET} 应用配置 (重启, sing-box 无热重载)"
        echo -e "${CYAN}5)${RESET} 状态查看"
        echo -e "${CYAN}6)${RESET} 清理历史遗留的防火墙规则 (孤儿规则)"
        echo -e "${CYAN}0)${RESET} 返回"
        read -r -p "请选择: " c || { echo; exit 0; }
        case "$c" in
            1) systemctl start "$SB_SERVICE" && sleep 1 && sys_status ;;
            2) systemctl stop "$SB_SERVICE";  sys_status ;;
            3) sb_restart ;;
            4) sb_restart ;;
            5) sys_status ;;
            6) sb_fw_purge_orphans ;;
            0) return ;;
            *) echo -e "${RED}无效选项 $c${RESET}" ;;
        esac
    done
}

sys_status() {
    local st ver
    st=$(systemctl is-active "$SB_SERVICE" 2>/dev/null)
    [[ -n "$st" ]] || st="unknown"
    ver=$(sb_current_version 2>/dev/null)
    [[ -n "$ver" ]] || ver="未安装"
    echo >&2
    echo "运行状态: $st" >&2
    echo "内核版本: $ver" >&2
    echo "占用端口: $(ss -tuln 2>/dev/null | awk 'NR>1{print $5}' | grep -oE '[0-9]+$' | sort -un | paste -sd, -)" >&2
    echo >&2
    # status 的退出码必须反映真实状态: inactive/unknown -> 1 (供自动化判断)
    [[ "$st" == "active" ]]
}

list_nodes() {
    print_title "节点列表"
    local f tag proto port form
    shopt -s nullglob
    for f in "$SB_CONFIG_DIR"/*.json; do
        [[ -f "$f" ]] || continue
        case "$(basename "$f")" in 00-*) continue;; esac
        proto="${f##*/}"; proto="${proto%%-*}"
        tag=$(jq -r '.inbounds[0].tag // "-"' "$f" 2>/dev/null)
        port=$(jq -r '.inbounds[0].listen_port // "-"' "$f" 2>/dev/null)
        form="-"
        if jq -e '.inbounds[0].tls.reality.enabled' "$f" >/dev/null 2>&1; then form="REALITY";         elif jq -e '.inbounds[0].tls' "$f" >/dev/null 2>&1; then form="TLS"; fi
        printf "  %-14s tag=%-20s port=%-6s %s\n" "$proto" "$tag" "$port" "$form"
    done
    shopt -u nullglob
}

delete_node() {
    local target="${1:-}"
    [[ -z "$target" ]] && { print_error "用法: delete_node <tag>"; return 1; }
    local file="" f t stem
    shopt -s nullglob
    for f in "$SB_CONFIG_DIR"/*.json; do
        [[ -f "$f" ]] || continue
        case "$(basename "$f")" in 00-*) continue;; esac
        t=$(jq -r '.inbounds[0].tag // empty' "$f" 2>/dev/null)
        stem=$(basename "$f" .json)          # e.g. vless-01
        stem_nd=$(printf '%s' "$stem" | tr -d '-')  # e.g. vless01
        if [[ "$t" == "$target" || "$stem" == "$target" || "$stem_nd" == "$target" ]]; then file="$f"; break; fi
    done
    shopt -u nullglob
    [[ -z "$file" ]] && { print_error "节点不存在: $target"; return 1; }
    local tag fw_port
    tag=$(jq -r '.inbounds[0].tag' "$file")
    fw_port=$(jq -r '.inbounds[0].listen_port // empty' "$file")
    if [[ -z "${SB_NONINTERACTIVE:-}" && -z "${SB_BATCH:-}" ]]; then
        read -r -p "确认删除节点 $tag ? [y/N]: " dc
        [[ "$(clean_input "$dc")" =~ ^[yY] ]] || { print_warn "已取消"; return 0; }
    fi
    rm -f "$file"
    rm -f "$SB_OUT_DIR/sb_share-$tag".* "$SB_OUT_DIR/sb_share-$tag"-*           "$SB_OUT_DIR/sb_client-$tag".* "$SB_OUT_DIR/sb_client-$tag"-*           "$SB_OUT_DIR/sb_meta-$tag".* "$SB_OUT_DIR/sb_meta-$tag"-* 2>/dev/null
    [[ -n "$fw_port" ]] && close_node_port "$fw_port" "$tag" 2>/dev/null || true
    if ! sb_check; then
        print_error "配置校验失败, 节点删除已回滚? 请检查"
        return 1
    fi
    sb_reload || print_warn "服务重载失败, 请手动确认服务状态"
    declare -F sb_regen_aggregate >/dev/null 2>&1 && sb_regen_aggregate
    declare -F sb_resync_cdn >/dev/null 2>&1 && sb_resync_cdn
    print_ok "已删除 $tag"
}

service_status() { sys_status; }

  check_all() {
      print_title "校验配置 + 服务状态"
      if sb_check; then
          sys_status
          # 原来默认是"SIGHUP 软重载", 而 sing-box 根本不支持 SIGHUP 重读配置:
          # 回车只是发个信号, 什么都不做, 却一路显示成功。改成默认重启。
          read -r -p "是否重启服务以应用新配置? [Y/重启, n=不重载]: " m
          case "$(clean_input "$m")" in
              n|N) : ;;
              *)   sb_restart ;;
          esac
      fi
  }

# ---- 安装 / 内核子菜单 (脚本更新与内核更新分离) ----
update_scripts() {
    local up="$SELF_DIR/src-upstream"
    if [[ ! -d "$up/.git" ]]; then
        print_info "本地无源码缓存, 全量安装后可用此热更新 (安装源: $up)"
        return 0
    fi
    git -C "$up" fetch -q origin main 2>/dev/null || { print_error "无法从 GitHub 获取最新脚本, 检查网络"; return 1; }
    local lo re; lo=$(git -C "$up" rev-parse --short HEAD); re=$(git -C "$up" rev-parse --short FETCH_HEAD)
    if [[ "$lo" == "$re" ]]; then print_ok "管理脚本已是最新版本 (当前: $lo)"; return 0; fi
    print_info "当前版本: $lo"; print_info "最新版本: $re"
    read -r -p "确认更新? [y/N]: " m
    # [y/N] 的默认是 N: 空回车/EOF 不能当确认 (否则无人值守时自动覆盖脚本)
    [[ "$(clean_input "$m")" == y* ]] || { print_warn "已取消更新"; return 0; }
    git -C "$up" reset -q --hard FETCH_HEAD
    cp -f "$up/src/sing-box.sh" "$SELF_DIR/" && cp -rf "$up/src/conf/." "$SELF_DIR/conf/"
    chmod +x "$SELF_DIR/sing-box.sh" "$SELF_DIR/conf/"*.sh
    sb_check && print_ok "管理脚本已更新到 $re (配置检查通过)" || print_error "更新后配置检查失败, 请检查 config/"
}

core_menu() {
    while true; do
        print_title "安装 / 内核管理"
        echo -e "${CYAN}1)${RESET} 初始化基础配置 (00-log / direct)"
        echo -e "${CYAN}2)${RESET} 安装/重装内核"
        echo -e "${CYAN}3)${RESET} 更新内核 (已是最新则跳过)"
        echo -e "${CYAN}4)${RESET} 版本管理 (当前/最新/指定)"
        echo -e "${CYAN}5)${RESET} 卸载内核 (仅删内核+service, 保留配置)"
        echo -e "${CYAN}6)${RESET} 更新管理脚本 (git, 与内核更新分离)"
        echo -e "${CYAN}7)${RESET} ${YELLOW}完整卸载面板${RESET} (内核+分享服务+全部节点/链接/配置)"
        echo -e "${CYAN}0)${RESET} 返回"
        read -r -p "请选择: " c || { clear; exit 0; }
        case "$c" in
            1) init_base ;;
            2) run_module core.sh install ;;
            3) run_module core.sh update ;;
            4) version_menu ;;
            5) run_module core.sh uninstall ;;
            6) update_scripts ;;
            7) run_module uninstall.sh ;;
            0) return ;;
            *) echo -e "${RED}无效选项 $c${RESET}" ;;
        esac
        read -r -p "按回车键返回..." _ || return 0
    done
}

net_menu() {
    while true; do
        print_title "网络管理 (转发/DNS/规则/出站)"
        echo -e "${CYAN}1)${RESET} 端口转发 (direct inbound)"
        echo -e "${CYAN}2)${RESET} DNS 管理"
        echo -e "${CYAN}3)${RESET} 规则集管理 (rule-set)"
        echo -e "${CYAN}4)${RESET} 出站管理 (outbound)"
        echo -e "${CYAN}5)${RESET} WARP 管理 (标记/域名/fail-open, warp-core 可选增强)"
        echo -e "${CYAN}0)${RESET} 返回"
        read -r -p "请选择: " c || { clear; exit 0; }
        case "$c" in
            1) run_module portforward.sh ;;
            2) run_module dns.sh ;;
            3) run_module ruleset.sh ;;
            4) run_module outbound.sh ;;
            5) run_sbcli warp menu ;;
            0) return ;;
            *) echo -e "${RED}无效选项 $c${RESET}" ;;
        esac
        read -r -p "按回车键返回..." _ || { clear; exit 0; }
    done
}

sys_info() {
    print_title "系统信息"
    sys_status
    echo -e "系统: $(uname -srm)   在线: $(awk '{u=$2+$4; t=$2+$4+$5; if (NR==1){x=u; y=t}} END{printf "%.0f%%", (x*100/y)}' /proc/uptime 2>/dev/null || echo -)"
    echo -e "端口占用 (本机):"
    ss -tlnp 2>/dev/null | awk 'NR>1 {print $4}' | grep -oE "[0-9]+$" | sort -un | tr '\n' ' '; echo
}

# ---- 主菜单 ----
show_menu() {
    local version_line status_text
    status_text=$(systemctl is-active "$SB_SERVICE" 2>/dev/null || echo "inactive")
    version_line=$(sb_current_version 2>/dev/null || echo "未安装")
    clear
    cat <<CATART
                       |\__/,|   (\\
                     _.|o o  |_   ) )
   -------------(((---(((-------------------
                   catmi.singbox
   -----------------------------------------
CATART
    echo -e "
${GREEN}SB-Panel — Sing-box 管理脚本${RESET}   ${GREEN}[ 服务端 · SERVER ]${RESET}
----------------------
${GREEN}1.${RESET} 安装 / 内核 (初始化/安装/更新/版本/卸载/脚本更新)
${GREEN}2.${RESET} 节点管理
${GREEN}3.${RESET} 分享链接管理
${GREEN}4.${RESET} 网络 (端口转发/DNS/规则集/出站)
${GREEN}5.${RESET} 服务管理 (启动/停止/重启/应用配置)
${GREEN}6.${RESET} 校验配置 + 重载
${GREEN}7.${RESET} 查看日志
${GREEN}8.${RESET} 列出全部配置文件
${GREEN}9.${RESET} 客户端产物 / JSON·YAML·分享链接 (查看/复制)
${GREEN}10.${RESET} CDN / Nginx 前置 (生成 nginx 配置 / 证书检测)
${GREEN}0.${RESET} 退出
----------------------
sing-box 服务状态: $([[ "$status_text" == "active" ]] && echo -e "${GREEN}运行中${RESET}" || echo -e "${RED}未运行${RESET}")
内核版本: ${GREEN}$version_line${RESET}
节点数:   ${GREEN}$(ls "$SB_CONFIG_DIR"/*.json 2>/dev/null | grep -v 'config/00-' | grep -cv '^-')${RESET}
----------------------"
    # 菜单有 1-10 共 10 项, 原来写 [0-9] 会让人以为选不了 10 ——
    # 而 10 恰好是 CDN/Nginx 前置, 也就是用户最早找不到的那个菜单。
    read -r -p "请输入选项 [0-10]: " choice || { clear; exit 0; }
    case "$choice" in
        1)  core_menu ;;
        2)  add_node_menu ;;
        3)  run_module share.sh ;;
        4)  net_menu ;;
        5)  service_menu ;;
        6)  check_all ;;
        7)  sb_journal 100; read -r -p "按回车键返回主菜单..." ;;
        8)  list_configs ;;
        9)  run_module artifacts.sh ;;
        10) run_module cdn.sh cdn_menu ;;
        0)  clear; exit 0 ;;
        *)  echo -e "${RED}无效选项 $choice${RESET}" ;;
    esac
    echo && read -r -p "按回车键返回主菜单..." _ || true
}

init_base() {
    [[ -x "$SB_BIN" ]] || { print_error "请先安装内核 (菜单 2)"; return 1; }
    mkdir -p "$SB_CONFIG_DIR" "$SB_OUT_DIR" "$SB_BACKUP_DIR"
    if [[ ! -f "$SB_CONFIG_DIR/00-log.json" ]]; then
        write_config "$SB_CONFIG_DIR/00-log.json" '{"log":{"level":"info","timestamp":true}}' || return 1
    fi
    if [[ ! -f "$SB_CONFIG_DIR/00-direct.json" ]]; then
        write_config "$SB_CONFIG_DIR/00-direct.json" '{"outbounds":[{"type":"direct","tag":"direct"}]}' || return 1
    fi
    sb_check || return 1
    if [[ ! -f "/etc/systemd/system/$SB_SERVICE.service" ]]; then
        bash "$SELF_DIR/conf/core.sh" service
    fi
    sb_restart || sb_reload
}

version_menu() {
    while true; do
        print_title "版本管理"
        echo -e "${CYAN}1)${RESET} 当前版本"
        echo -e "${CYAN}2)${RESET} 最新 stable"
        echo -e "${CYAN}3)${RESET} 安装指定版本"
        echo -e "${CYAN}4)${RESET} 安装最新 pre-release (默认不推荐)"
        echo -e "${CYAN}0)${RESET} 返回"
        read -r -p "请选择: " vc
        case "$vc" in
            1) sb_current_version; read -r -p "按回车继续..." ;;
            2) sb_latest_version;  read -r -p "按回车继续..." ;;
            3)
                read -r -p "版本号 (如 1.14.1): " vv
                run_module core.sh install "${vv#v}"
                read -r -p "按回车继续..."
                ;;
            4) run_module core.sh install-pre; read -r -p "按回车继续..." ;;
            0) return ;;
            *) ;;
        esac
    done
}

list_configs() {
    print_title "config/ 配置文件"
    ls -1 "$SB_CONFIG_DIR"/*.json 2>/dev/null || print_warn "目录为空"
}

client_info_menu() {
    print_title "客户端地址 / Web UI 信息"
    local ip; ip=$(default_server_ip)
    local share_base="$(grep -h 'share_tag-' "$SB_OUT_DIR"/share_tag-*.txt 2>/dev/null | head -1)"
    echo -e "${CYAN}HTTP / SOCKS (mixed):${RESET}   http://<LAN-IP>:2080  ·  socks5://<LAN-IP>:2080  (客户端 machine 上)"
    echo -e "${CYAN}Clash API:${RESET}            http://<LAN-IP>:19090  (secret 调用必经)"
    echo -e "${CYAN}Web UI (metacubexd):${RESET}  http://<LAN-IP>:19090/ui/"
    echo -e "${CYAN}分享链接样例:${RESET}        $(ls "$SB_OUT_DIR"/share_tag-*.txt 2>/dev/null | head -1 >/dev/null && cat "$SB_OUT_DIR/share_tag-*.txt" | head -1 || echo '尚未生成')"
    echo
    echo "—— 本机端口占用 (避让参考) ——"
    ss -tlnp 2>/dev/null | awk 'NR>1 {print $4}' | grep -oE "[0-9]+$" | sort -un | tr '\n' ' '
    echo
}

# 菜单 11: 不再无脑全协议一键。先说明推荐集与风险, 用户勾选协议后
# 走 sbcli batch add (非交互引擎, 已存在跳过/CDN 与 nginx 需显式开启);
# 输入 old 仍可进旧 batch.sh 全协议菜单。
batch_checkbox_menu() {
    print_title "勾选协议批量生成"
    echo -e "${CYAN}推荐集 (回车默认):${RESET} reality,hysteria2,anytls,shadowsocks" >&2
    echo -e "  直连基础组合: 覆盖 REALITY / Hysteria2 / AnyTLS / SS-2022, 端口与暴露面适中。" >&2
    echo -e "${YELLOW}风险说明:${RESET}" >&2
    echo -e "  - 全选 (ALL) 会一次开十余个监听端口, 暴露面与被扫/被封概率都明显上升;" >&2
    echo -e "  - naive 客户端依赖与内核同目录的 libcronet.so, 缺失时产物连不上;" >&2
    echo -e "  - CDN 模式会改 Nginx 且节点只听本机, 非交互默认不开, 需显式开启;" >&2
    echo -e "  - 已存在的协议默认跳过; 覆盖会换端口/凭据, 已发出的分享链接立即失效;" >&2
    echo -e "  - 自签证书仅支持 pin 的客户端能连, 真证书兼容性最好。" >&2
    echo -e "可选协议: reality hysteria2 anytls vless shadowsocks tuic vmess trojan naive shadowtls snell" >&2
    local inp
    read -r -p "输入协议逗号列表 (回车=推荐集, old=旧全协议菜单, 0=取消): " inp || { echo; return 1; }
    inp=$(clean_input "$inp")
    case "$inp" in
        0) print_warn "已取消"; return 1 ;;
        old|legacy) run_module batch.sh; return $? ;;
        "") run_sbcli batch add --recommended; return $? ;;
        all|ALL) run_sbcli batch add --all --yes; return $? ;;
    esac
    inp="${inp// /}"
    run_sbcli batch add --select "$inp"
    return $?
}

add_node_menu() {
    clear
    echo -e "
${GREEN}添加节点${RESET}
----------------------
${GREEN}1.${RESET} 添加 Reality 节点 (VLESS-REALITY/Vision | TLS 或 Reality)
${GREEN}2.${RESET} 添加 Hysteria2 节点
${GREEN}3.${RESET} 添加 AnyTLS 节点 (可选 REALITY · 非 Reality 形态 mihomo 也能用)
${GREEN}4.${RESET} 添加 VLESS 节点 (WS+TLS)
${GREEN}5.${RESET} 添加 Shadowsocks 节点 (2022)
${GREEN}6.${RESET} 添加 TUIC 节点 (v5 · 仅 TLS, 不支持 Reality)
${GREEN}7.${RESET} 添加 VMess 节点 (ws/grpc/h2/tcp + TLS/Reality)
${GREEN}8.${RESET} 添加 Trojan 节点 (TCP+Reality [默认])
${GREEN}9.${RESET} 添加 NaiveProxy 节点 (HTTP/2)
${GREEN}10.${RESET} 添加 ShadowTLS+v3 节点 (内层 SS-2022)
${GREEN}11.${RESET} 勾选协议批量生成 (batch · 先看推荐集与风险, 再勾选; 旧全协议菜单输入 old)
${GREEN}12.${RESET} 添加 Snell 节点 (sing-box 原生 v5/v6 · 无 TLS)
${RED}13.${RESET} 清空全部节点 (批量删除 + 吊销所有分享链接)
${GREEN}0.${RESET} 返回主菜单
----------------------"
    read -r -p "请输入选项 [0-13]: " nchoice || { echo; exit 0; }
    local module
    case "$nchoice" in
        1) module=reality.sh ;;
        2) module=hysteria2.sh ;;
        3) module=anytls.sh ;;
        4) module=vless.sh ;;
        5) module=shadowsocks.sh ;;
        6) module=tuic.sh ;;
        7) module=vmess.sh ;;
        8) module=trojan.sh ;;
        9) module=naive.sh ;;
        10) module=shadowtls.sh ;;
        11) batch_checkbox_menu; return ;;
        12) module=snell.sh ;;
        13) bash "$SELF_DIR/conf/batch.sh" wipe; return ;;
        0) return ;;
        *) print_error "无效选项"; return ;;
    esac
    if [[ -f "$SELF_DIR/conf/$module" ]]; then
        bash "$SELF_DIR/conf/$module"
    else
        print_warn "协议模块 $module 尚未实现 (Phase 3 开发中)"
    fi
    # 协议模块内部已走 check+重载；此处不再重复重启
}

if [[ -n "${1:-}" ]]; then
    # CLI 模式（供自动化/其他模块调用）; 各分支透传真实 exit code。
    # 顶层任何位置带 --json/--yes 都属于非交互接口, 原样转发 sbcli。
    for _a in "$@"; do
        case "$_a" in
            --json|--yes) run_sbcli "$@"; exit $? ;;
        esac
    done
    case "$1" in
        init)    init_base ;;
        check)   sb_check ;;
        reload)  sb_reload ;;
        restart) sb_restart ;;
        status)  sys_status ;;
        service)
            case "${2:-}" in
                start)
                    systemctl start "$SB_SERVICE" && sleep 1
                    if systemctl is-active "$SB_SERVICE" >/dev/null 2>&1; then
                        print_ok "$SB_SERVICE 已启动 (active)"; exit 0
                    fi
                    print_error "$SB_SERVICE 启动失败 (未进入 active)"
                    journalctl -u "$SB_SERVICE" -n 10 --no-pager 2>/dev/null | tail -10 >&2
                    exit 1 ;;
                stop)
                    systemctl stop "$SB_SERVICE"
                    if systemctl is-active "$SB_SERVICE" >/dev/null 2>&1; then
                        print_error "$SB_SERVICE 停止失败 (仍为 active)"; exit 1
                    fi
                    print_ok "$SB_SERVICE 已停止"; exit 0 ;;
                restart) sb_restart ;;
                status)  service_status ;;
                *) echo "用法: $0 service [start|stop|restart|status]" >&2; exit 2 ;;
            esac ;;
        list)    list_configs ;;
        kernel|config|endpoint|warp) run_sbcli "$@" ;;
        node)
            case "${2:-}" in
                list)   list_nodes ;;
                del|delete|rm)
                    shift 2; SB_NONINTERACTIVE=1 SB_BATCH=1 delete_node "$@" ;;
                add)
                    # 带额外参数 (端口/证书/开关等) -> 非交互引擎 sbcli;
                    # 只有协议名时保留旧的模块 add 路径 (环境变量驱动)。
                    if (( $# > 3 )); then
                        run_sbcli "$@"; exit $?
                    fi
                    shift 2
                    proto="${1:-}"; shift || true
                    if [[ -z "$proto" ]]; then
                        echo "用法: $0 node add <proto> [参数...]  (带参数走 sbcli, 详见 docs)" >&2
                        exit 2
                    fi
                    if [[ -f "$SELF_DIR/conf/$proto.sh" || -f "$SELF_DIR/conf/$proto" ]]; then
                        mod="$proto.sh"
                        [[ -f "$SELF_DIR/conf/$mod" ]] || mod="$proto"
                        SB_BATCH=1 SB_NONINTERACTIVE=1 bash "$SELF_DIR/conf/$mod" add </dev/null
                    else
                        echo "未知协议模块: $proto" >&2; exit 2
                    fi ;;
                *)  echo "用法: $0 node [list|add <proto> [参数...]|del <tag>]" >&2; exit 2 ;;
            esac ;;
        batch)
            # 旧入口 (无参/deploy/run/wipe/main) 仍走 batch.sh, 且必须 shift
            # 掉 "batch" 本身, 否则 batch.sh 把它当未知参数; 其余子命令
            # (add 等) 转发 sbcli batch。
            case "${2:-}" in
                ""|deploy|run|wipe|main) shift; run_module batch.sh "$@" ;;
                *) run_sbcli "$@" ;;
            esac ;;
        batch-deploy)
            shift
            # 透传协议选择: SB_BATCH_PROTOS="A B C" 或 "ALL"
            if [[ -n "${1:-}" ]]; then
                export SB_BATCH_PROTOS="$*"
            fi
            # 若通过环境变量提供了协议选择, 也进入非交互/快速模式
            if [[ -n "${SB_BATCH_PROTOS:-}" ]]; then
                export SB_BATCH_QUICK=1 SB_NONINTERACTIVE=1
            fi
            # 注意: 主进程不设 SB_BATCH=1, 否则 lib.sh 的 read 覆盖会破坏
            # batch_main 内的 while-read 循环 (sb_addr6 等) 导致无限循环。
            # 协议子进程仍由 batch.sh 自行设置 SB_BATCH=1。
            run_module batch.sh deploy ;;
        artifacts|cl)  shift; run_module artifacts.sh "$@" ;;
        menu)    while true; do show_menu; done ;;
        *) echo "用法: sing-box.sh [init|check|reload|restart|status|service start|stop|restart|status|list|node list|node add <proto> [参数...]|node del <tag>|kernel ...|config ...|batch [add ...]|batch-deploy [letters...]|artifacts|menu] [--json] [--yes]" >&2; exit 2 ;;
    esac
    exit $?
fi
while true; do
    show_menu
done
