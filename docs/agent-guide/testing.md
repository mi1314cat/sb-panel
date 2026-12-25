# Testing

## 静态检查
- `bash -n src/conf/*.sh src/sing-box.sh`
- `shellcheck -S warning`

## 回归
- 原终端入口可用: `sing-box.sh` 无参数进菜单。
- 单协议创建调用链: `SB_BATCH=1 ... conf/vless.sh add`
- 非交互不等待: stdin </dev/null 不阻塞。
- 缺失/无效参数报错 + 非零退出码。

## RN 实测 (安全边界)
- 独立测试配置/端口；备份；不碰 SSH 端口。
- 清理测试资源，恢复原始状态。

## CC 限制
- 仅只读/客户端验证；不覆盖核心配置。

## 备份恢复
- `backup_config config`；失败时从 backup 恢复 + sb_check && sb_reload。
