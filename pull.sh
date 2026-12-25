#!/bin/bash
# ==============================================================
# pull.sh — SB-Panel GitHub 拉取/更新脚本
# 用法:
#   bash pull.sh              # 全新克隆到 ./sb-panel
#   bash pull.sh update       # 在当前目录更新 (git pull)
#   bash pull.sh <目录>       # 克隆到指定目录
# ==============================================================
set -euo pipefail

REPO_URL="https://github.com/mi1314cat/sb-panel.git"
DEFAULT_DIR="sb-panel"

action="${1:-clone}"

case "$action" in
    update)
        if [[ ! -d .git ]]; then
            echo "[错误] 当前目录不是 git 仓库, 无法更新" >&2
            exit 1
        fi
        echo "[信息] 更新代码..."
        git pull --ff-only origin main
        echo "[完成] 已更新到最新版本"
        ;;
    clone|*)
        target="${1:-$DEFAULT_DIR}"
        if [[ -d "$target/.git" ]]; then
            echo "[信息] 目录 $target 已存在, 执行更新..."
            git -C "$target" pull --ff-only origin main
            echo "[完成] 已更新"
        else
            echo "[信息] 克隆到 $target ..."
            git clone "$REPO_URL" "$target"
            echo "[完成] 克隆完成"
            echo "[提示] 进入目录: cd $target"
            echo "[提示] 安装: bash install.sh"
        fi
        ;;
esac
