# Function Map (真实存在的函数)

## src/sing-box.sh
- `show_menu`, `add_node_menu`, `core_menu`, `service_menu`, `net_menu`
- `init_base`, `sys_status`, `service_status`, `list_configs`, `list_nodes`, `delete_node`
- `check_all`, `update_scripts`, `version_menu`, `sys_info`, `client_info_menu`
- CLI 分派: init|check|reload|restart|status|service|list|node|batch|batch-deploy|artifacts|menu

## src/conf/lib.sh (节选)
- `safe_read`, `safe_read_port`, `clean_input`
- `backup_config`, `write_config`, `sb_check`, `sb_reload`, `sb_restart`
- `ask_cert`, `sb_ask_preset`, `sb_ask_transport`, `sb_ask_multiplex`, `sb_ask_ech`, `sb_ask_fragment`
- `open_port`, `close_node_port`, `sb_fw_purge_orphans`
- `sb_regen_aggregate`, `sb_resync_cdn`, `sb_cdn_enabled`, `sb_cdn_finalize`, `sb_cdn_autosetup`
- `sb_mux_supported`, `sb_mux_tier_name`, `sb_addr4`, `sb_addr6`, `sb_addr_family_get/set`
- `ask_utls_fingerprint`, `ask_server_addr`, `ask_listen_addr`, `ask_access_mode`
- `sb_scan_certs`, `pick_trusted_cert_verbose`, `extract_cert_domain`, `cert_not_expired`

## src/conf/<proto>.sh
- `add_config`, `list_configs`, `delete_config` (snell 还有 `edit_config`)
- CLI: `add | list | del | check` (snell: add/edit/list/del)

## src/conf/batch.sh
- `batch_main`, `wipe_all_nodes`, `wipe_proto`, `prune_orphan_artifacts`, `drop_node_artifacts`
- `node_tags_of`, `batch_select_protocols`, `batch_proto_index`
- CLI: `wipe | main | deploy | run | (default main)`

## src/conf/share.sh
- `create`, `list`, `toggle`, `del`, `regen`, `check`, `create-all`, `create-yaml`
