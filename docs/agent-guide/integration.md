# Integration (未来统一管理接入)

## 接入点
- 可执行入口: `panel.sh` / `src/sing-box.sh`
- 配置目录: `$SB_CONFIG_DIR` (不要直接修改文件，走入口)
- 服务: systemd `sing-box.service`

## 稳定能力
- 节点查询: `node list`
- 节点删除: `node del <tag>`
- 状态查询: `service status`
- 批量部署: `batch-deploy`
- 配置校验: `check`
- 重启/重载: `restart`/`reload`

## 不稳定/内部
- 单节点创建的细粒度参数化仍以 env 驱动，完整 CLI 参数化为后续工作。
- 直接写 config/*.json 不受支持。

## 成功/失败/回滚识别
- 退出码 0 = 成功；非 0 = 失败。
- 校验失败时模块自动删除非法文件并返回非 0。
- 批量失败时保留最后可用配置，需手动检查 backup。

## 不支持
- 数据库/REST API/守护进程；PCC 逻辑不在本项目。
