# Architecture

## 模块职责
- `src/sing-box.sh`: 主入口、菜单、服务管理、CLI 分派。
- `src/conf/lib.sh`: 公共函数、预置表、证书/ECH/CDN/防火墙/多路复用逻辑。
- `src/conf/<proto>.sh`: 单协议节点创建/查询/删除 (add_config/list_configs/delete_config)。
- `src/conf/batch.sh`: 批量协议部署编排，调用各协议 add_config。
- `src/conf/share.sh`: 分享链接管理。
- `src/conf/artifacts.sh`: 客户端产物导出。
- `src/conf/cdn*.sh`: CDN/nginx 前置。
- `src/client/*`: 客户端面板与转换器。

## 入口与调用链
- 交互: `sing-box.sh` (无参数) → show_menu → run_module <mod>.sh
- 非交互: `sing-box.sh <cmd>` → case 分派 → 函数/模块
- 批量: `batch.sh` → batch_main → 为每个协议 `bash conf/<proto>.sh add` (子进程, SB_BATCH=1)

## 配置读写流程
- 配置目录: `$SB_CONFIG_DIR` (默认 $SB_ROOT/config)
- 每节点一个 `config/<proto>-NN.json`，sing-box 用 `-C config` 合并加载。
- `write_config` 写文件；`sb_check` 执行 sing-box check；失败则删除自身文件。
- 备份: `backup_config config` → `$SB_BACKUP_DIR`.

## 服务生命周期
- systemd 单元: sing-box.service
- 启动/重启: `sb_restart`, `sb_reload` (HUP)
- 回滚: 清空/批量失败时从 backup 恢复。

## 回滚流程
- 批量/清空前 `backup_config config`。
- 校验失败 → 恢复备份目录 → sb_check && sb_reload。
