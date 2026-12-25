# Compatibility

## 内核版本
- 目标: sing-box 1.14.x (RN 实测 1.14.9)
- 文档基线: 1.14.2

## 字段差异 (节选)
| 字段/行为 | 状态 | 说明 |
|---|---|---|
| download_detour | 已废弃 | 迁移到 http_client (lib.sh sb_ensure_http_client) |
| independent_cache | 已删除 (1.14) | v2rayN 生成的旧配置会 FATAL |
| domain_strategy | 已废弃 | 迁移到 domain resolver |
| stack (tun) | 已废弃 (1.15+ 移除) | 不写默认 system |
| override_address/port (direct) | 已删除 (1.13) | 用 rule actions |
| multiplex.protocol | 出站才有 | 服务端入站不写 protocol |
| transport.type=tcp | 不存在 | 省略 transport 字段 |

## 未确认
- 1.15+ 新字段未评估；升级前需重新验证。
- PQ 签名方案 (pq_signature_schemes_enabled) 已废弃，未确认替代。
