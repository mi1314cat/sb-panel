# AGENT.md — SB-Panel 接入指南（给 AI Agent / 其他项目）

sing-box 管理项目：服务端节点管理 + 客户端配置生成，11 协议。详细文档：[docs/agent-guide](docs/agent-guide)、[docs/integration.md](docs/integration.md)。

## 安装

一条一键命令，进去选服务端/客户端：

```bash
bash <(curl -Ls https://raw.githubusercontent.com/mi1314cat/sb-panel/main/install.sh || curl --noproxy '*' -Ls https://raw.githubusercontent.com/mi1314cat/sb-panel/main/install.sh)  # 失效代理变量时自动直连兜底
```

非交互（其他项目调用）：`install.sh server|client`、`install.sh update`，或本地源 `--local <dir>`。

布局（catmi 统一）：服务端 `/root/catmi/sing-box`、客户端 `/root/catmi/sing-box-client`（`client.sh` 在根内，`/usr/local/bin/sb-client` 软链指它；旧 `/opt/sb-client` 更新自动迁移+软链兼容，unit 仍在 `/etc/systemd/system`）。`SRV_ROOT`/`CLI_ROOT` 显式覆盖保留，隔离根不迁移现网旧目录、不抢全局命令/unit。

## 非交互调用约定

- 正式契约入口 `sbcli`（`src/conf/sbcli.py`）：命令后添参数即可跑，无 TTY 不阻塞；`--json/--yes`。
- 退出码：0 成功、1 运行失败、2 用法/缺参、3 校验/冲突、4 不存在、5 批量部分成功。零假成功。
- 节点细粒度参数覆盖 11 协议；写操作事务化：快照 → `sing-box check` → 重启验活 → 失败回滚；内核更新与脚本更新分离、哈希校验、失败回退上一版。
- 一键全协议可勾选并标注暴露/风险，默认推荐集 reality+hysteria2+anytls+shadowsocks，不默认全开。
- 字段随官方内核更新：生成配置以最新稳定内核校验为准，弃用字段不生成。

## 分享联合

调用公共 Share-Service（provider=`sing-box`）：分享链接后加 `/tun?platform=android|desktop` 得手机/电脑 TUN 配置；卸载默认吊销本 provider 的公共分享（`--keep-shares` 保留），不碰其他 provider。

## 安全边界

- 不做多用户/二维码订阅。WARP 为可选增强：只调用 warp-core CLI/JSON（`sbcli warp status|ensure|mark|domain|fail-open|auto-install|cleanup|uninstall-check|watchdog|menu`，菜单网络管理 5），没装建节点正常、启用自动装可关、每内核独立账号、fail-open watchdog 探活切换、落地故障切 WARP 不支持明确报错。feeder 转化器托管接口 `sbcli feeder ensure|run|status|stop|restart|check` 供 HY2 等无 WG 出站内核调用：配置调用方生成，SB 负责二进制/check/独立单元托管，调用方从本仓拉取安装后调接口、不内嵌二进制。
- 非交互默认不改 Nginx；CDN 插入须显式确认。
- 改网络前武装回滚、保 SSH；仓库不含密钥与服务器信息。
