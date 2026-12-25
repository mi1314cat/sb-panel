#!/bin/bash
# 兼容入口: 代理到 sing-box.sh, 保持已有使用方式不变
exec "$(dirname "$0")/src/sing-box.sh" "$@"
