# Non-Interactive Mode

## 入口
- `src/sing-box.sh` / `panel.sh` (代理)

## 命令
- `panel.sh init`
- `panel.sh check`
- `panel.sh reload|restart`
- `panel.sh status` / `panel.sh service status`
- `panel.sh list` (config 文件)
- `panel.sh node list`
- `panel.sh node del <tag>`
- `panel.sh node add <proto>` (需环境变量驱动)
- `panel.sh batch` (交互)
- `panel.sh batch-deploy [letters...]` (或 env `SB_BATCH_PROTOS`)
- `panel.sh artifacts ...`

## 必填/默认
- 缺失必要参数 → 明确报错 + 非零退出码。
- 非交互模式禁止隐藏 read/菜单/确认。

## 环境变量 (批量)
- `SB_BATCH_PROTOS="A B C" | "ALL" | "R1"`
- `SB_BATCH_OVERWRITE=1`, `SB_BATCH_QUICK=1`
- `SB_BATCH_PORT_START`, `SB_BATCH_PORT_END`
- `SB_BATCH_CERT=real|self`, `SB_BATCH_CERT_CRT/KEY/DOMAIN`
- `SB_BATCH_MUX`, `SB_BATCH_MUX_PROFILE`
- `SB_BATCH_HOP`, `SB_BATCH_OBFS`
- `SB_NONINTERACTIVE=1`

## 退出码
- 0 成功；非 0 失败。模块透传真实 exit code。
