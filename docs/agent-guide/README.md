<<<<<<< HEAD
# Agent Guide — SB / sb-panel
=======
# Agent Guide — SB / sing-box-core
>>>>>>> 18bb6a34ea3aeceb944f71b4ad7ae72bba550a16

## 项目定位
SB-Panel：个人 sing-box 服务端/客户端管理面板。单内核 + 单 systemd 服务 + 配置目录多文件合并。
生产面板，非 PCC 子项目。未来统一管理项目仅作为潜在调用方。

## 接手顺序
1. 读本目录 README → architecture → function-map → non-interactive → batch-deploy → compatibility → testing → maintenance → integration。
2. 克隆仓库，记录 HEAD commit 与分支。
3. 运行 `bash -n` + shellcheck 对所有 src/conf/*.sh。
4. 在 RN 测试机上做受限实测（见 testing.md）。

## 关键禁令
- 不整体重写、不推倒重做、不建平行面板/第二套配置生成器。
- 不删除已有功能、不大规模重命名/移动文件。
- 不引入数据库/REST API/守护进程/公共框架/PCC 逻辑。
- 不修改 SSH 端口、不关闭其他服务端口。
- 不 Push/Merge/Release，不索取 Token。
- 非交互模式不得有任何隐藏 read/菜单等待/确认阻塞。

## 入口文件
- `install.sh` — 一键安装
- `src/sing-box.sh` — 服务端面板主入口（含 CLI）
- `panel.sh` — 兼容入口，代理到 src/sing-box.sh
- `src/client/client.sh` — 客户端面板
- `src/conf/batch.sh` — 批量部署
- `src/conf/lib.sh` — 公共函数/预置表

## 当前版本
- 仓库 HEAD: fd23142e4c64edd27663caa2247fa96d42a3b43e (main)
- sing-box 目标: 1.14.x (RN 实测 1.14.9)
- VERSION 文件: 63f7afcfa0e3

## 文档索引
- architecture.md, function-map.md, non-interactive.md, integration.md, batch-deploy.md, compatibility.md, testing.md, maintenance.md
