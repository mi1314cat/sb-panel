#!/bin/bash
# 兼容入口: 代理到 sing-box.sh
# 支持源码结构 (src/sing-box.sh) 和部署结构 (sing-box.sh 在同目录)
if [[ -f "$(dirname "$0")/src/sing-box.sh" ]]; then
    exec "$(dirname "$0")/src/sing-box.sh" "$@"
elif [[ -f "$(dirname "$0")/sing-box.sh" ]]; then
    exec "$(dirname "$0")/sing-box.sh" "$@"
else
    echo "找不到 sing-box.sh" >&2
    exit 1
fi
