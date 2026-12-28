# SB-Panel 非交互接入规范（sbcli）

其他项目无人值守接入：命令后添参数即可运行，无 TTY、不阻塞、不模拟菜单。

## 入口

```bash
python3 src/conf/sbcli.py --json --yes <command> [args]
# 或经主入口转发（--json/--yes 任意位置均可）：
bash src/sing-box.sh --json node add reality --port 21001 --server example.com
```

全局开关 `--json --yes` 放在子命令前。`--json` 时 stdout 只有
`{"ok":bool,"code":int,"data":...,"error":...}`，日志走 stderr。

退出码：`0` 成功且已生效 / `1` 运行失败 / `2` 用法错误（缺参、未知命令）/
`3` 校验或冲突（重名、端口占用、配置 check 失败）/ `4` 不存在 /
`5` 批量部分成功。失败绝不返回 0。

环境变量：`SB_ROOT`（默认 `/root/catmi/sing-box`）、客户端 `CLI_ROOT`/`CLIENT_ROOT`（默认 `/root/catmi/sing-box-client`，旧 `/opt/sb-client` 更新时自动迁移并留软链兼容）、`SB_CONFIG_DIR`、
`SB_OUT_DIR`、`SB_BACKUP_DIR`、`SB_BIN`、`SB_SERVICE`。密钥不走 argv：
WireGuard 私钥用 `--private-key-env VAR` 或 `--private-key-file`。

## 常用命令

```bash
sbcli --json status
sbcli --json node list
sbcli --json node add reality --port 21001 --server <公网地址> [--sni www.microsoft.com]
sbcli --json node add hysteria2 --port 21002 --server <addr> --self-signed --masquerade https://example.com
sbcli --json node add vless --transport ws --path /ws --port 21003 --server <addr> --domain <域名> --cert <crt> --key <key>
sbcli --json --yes node del <tag>
sbcli --json batch list                 # 协议/暴露场景/风险/是否推荐
sbcli --json batch add --dry-run        # 预览默认推荐集与计划端口，不写盘
sbcli --json batch add --select reality,hysteria2,shadowsocks --port-start 21000 --server <addr>
sbcli --json --yes batch add --all      # 全协议需 --yes，暴露面大
sbcli --json kernel status|update|rollback
sbcli --json kernel install --version 1.14.11
sbcli --json config check|backup
sbcli --json --yes config restore <name>
sbcli --json service start|stop|restart|status
sbcli --json endpoint list
sbcli --json --yes uninstall --force [--purge] [--keep-shares]
```

`uninstall` 与 `uninstall.sh` 一致：停服务、删 unit，并吊销公共分享服务中
`provider=sing-box` 的全部记录（只删自己的，不停公共服务、不碰 M/X 的分享；
`--keep-shares` 可保留，如卸载重装）。结果在 `data.share_revoke_status`
（`absent` 未装分享服务跳过 / `revoked` / `kept` / `partial` / `failed`）与
`shares_revoked` / `shares_revoke_failed`；吊销未完全成功时卸载照常完成但
退出码 `5`，不假成功。分享服务定位可经 `SB_SHARE_BASE_URL` /
`SB_SHARE_ADMIN_TOKEN` / `SB_SHARE_ADMIN_TOKEN_FILE` / `SB_SHARE_ETC` /
`SB_SHARE_PORT_FILE` 覆盖，admin token 只发往回环地址。

协议：reality / vless / vmess / trojan / shadowsocks / tuic / hysteria2 /
anytls / naive / shadowtls / snell。节点参数：`--port --listen --tag
--server --domain/--sni --cert --key --self-signed --uuid --password
--username --transport --path --service-name --flow --method --congestion
--obfs-type --obfs-password --up-mbps --down-mbps --version --psk
--masquerade --bbr-profile --disable-chrome-parrot --no-restart`。

产物：`config/<proto>-<tag>.json`（服务端 inbound）、
`out/sb_client-<tag>.json`（客户端 outbound）、`out/sb_meta-<tag>.json`
（凭据/TLS 模式/风险标注，0600）。

## 事务与回退

node add/del、batch、config restore、endpoint、kernel install/update
均为事务：快照 → 写 → `sing-box check -C config` → 原本运行则重启验活 →
任一步失败全回滚并返回非零。内核更新保留 `libcronet.so` 与二进制同目录，
旧内核备份在 `backup/kernel-prev`，`kernel rollback` 可恢复。
Nginx 前置默认不静默修改：非交互需显式 `SB_CDN_NGINX_YES=1`。

## 一键全协议选择

默认推荐集 reality+hysteria2+anytls+shadowsocks（直连强形态）。
`batch list` 给出每协议 exposure（public/cdn/udp/compat）与 risk；
勾选 `--select`，全选 `--all` 需 `--yes`。菜单 11 同为勾选，回车=推荐集。

## 客户端

`client.sh --json status`、`client.sh switch <tag>`（Clash API）、
`client.sh test [tag]`（delay API）、`client.sh uninstall --yes`。
订阅分发 TUN 模板分平台：`sub_server.py --platform android|desktop`
（默认 desktop，不写 Android 专属字段）。
