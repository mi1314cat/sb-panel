# Batch Deploy

## 协议清单 (字母编号)
A reality  B hysteria2  C anytls  D vless  E shadowsocks  F tuic
G vmess  H trojan  I naive  J shadowtls  K snell

## 选择语法
- 多选: `A B C` 或 `A,B,C`
- 推荐组合: R1 直连基础 / R2 CDN / R3 UDP/QUIC
- 全选: `ALL` / `R4`
- 取消: `0`

## 推荐组合
- R1: reality, anytls, shadowsocks, snell
- R2: vless, vmess, trojan (CDN 能力)
- R3: hysteria2, tuic (UDP/QUIC)

## 单协议推荐参数
- 端口: 20000-25000 默认随机；环境变量 SB_BATCH_PORT_START/END
- 证书: 真证书优先，自签回退
- TLS/域名/路径: 按各协议默认

## 依赖条件
- CDN 需真证书 + ws/grpc/http 传输。
- REALITY 变体自动补齐 (vmess/trojan/anytls)。

## 失败处理
- 单协议失败不中断整体；最终汇总成功/失败/跳过。
- 配置校验失败 → 恢复最后可用配置。
- 不覆盖已有节点 (幂等)，除非 SB_BATCH_OVERWRITE=1。

## 新增协议接入
- 在 PROTOS / BATCH_PROTO_NAMES / LETTERS 中追加。
- 实现 conf/<proto>.sh 的 add_config，支持 SB_BATCH env。
