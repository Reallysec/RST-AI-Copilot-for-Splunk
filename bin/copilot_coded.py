# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
"""错误码表 + 库层带码异常（纯模块，不 import splunk）。

中文文案的唯一真源是这里的 MESSAGES；英文在前端 `frontend/src/locales/errors.ts`，
`tests/test_api_errors.py` 盯着两张表一致。搜索命令不经过前端，用的英文表
`copilot_coded_en.py` 由 `scripts/gen_coded_en.py` 从 errors.ts 生成（改了 errors.ts 就重跑）。

库层（通道、工单、更新、基线……）不该依赖 splunk.admin，所以它们抛 CodedError /
CodedValueError：str() 仍是渲染好的中文，日志、投递记录读起来和以前一样；handler
基类（copilot_base.execute）顺着异常链找到它，改写成前端能按码翻译的 JSON 体。
handler 自己直接 raise 的仍用 copilot_api_errors.ApiError。
"""
from __future__ import annotations

MESSAGES: dict[str, str] = {
    # ── 授权 / 限流 ──────────────────────────────────────────────
    "forbidden": "当前角色缺少 {capability} 权限，请联系 Splunk 管理员分配角色。",
    "read_only": "只读角色不能执行写操作，请联系管理员。",
    "rate_limited": "请求过于频繁，请约 {seconds} 秒后重试（每用户上限 {rate}/min）。",
    "state_kind_reserved": "kind={kind} 是保留类型，不能直接写入或删除。",
    "kv_unavailable": "KV Store 暂时不可用（splunkd 刚重启时常见），请稍后重试。",
    # ── License ─────────────────────────────────────────────────
    "license_required": "尚未安装许可，请到「系统设置 → 产品激活」激活。",
    "license_invalid": "License 无效：{reason}",
    "license_expired": "License 已过期，服务已锁定。请联系销售续费。",
    "license_revoked": "License 已被撤销。请联系销售。",
    "license_host_mismatch": "这份离线许可绑定的是另一台主机，本机不能使用。详见「系统设置 → 产品激活」。",
    "license_offline_grace_expired": "许可服务器长期不可达，离线宽限已用完。请检查到 license server 的网络。",
    "license_node_limit_reached": (
        "许可服务器拒绝激活本机：这份许可的 {max_nodes} 个节点已用满（搜索头集群的每个成员各算一个节点）。"
        "请联系技术支持提高上限，或注销一台不再使用的主机。"
    ),
    "license_check_failed": "许可校验无法进行：{reason}",
    "license_unavailable": "许可 SDK 不可用：{reason}",
    "machine_id_unreadable": "无法读取本机硬件标识：{reason}",
    "license_terms_not_accepted": "激活许可证前，请先阅读并同意企业版商业许可协议 v{version}。",
    "license_terms_unavailable": "暂时无法记录你对商业许可协议的同意（KV Store 或身份查询失败，splunkd 刚重启时常见），许可证没有安装，请稍后再试。",
    "license_activate_failed": "License 激活失败：{reason}",
    "license_activate_error": "License 激活异常：{reason}",
    "license_deactivate_error": "License 撤销异常：{reason}",
    "feature_sealed": (
        "「{feature}」属于企业版，需要企业版许可。"
        "到「系统设置 → 产品激活」导入许可后即可使用。"
    ),
    # 许可含这项功能，但引擎在这台主机上解不开（许可没带 keyring、指纹取不到、
    # 包里缺密文）。这不是「升级」能解决的，界面不弹升级框。
    "engine_locked": (
        "「{feature}」已包含在许可里，但这台主机上无法启用它的引擎。"
        "请到「系统设置 → 产品激活」刷新许可；仍不行请联系技术支持。"
    ),
    # ── 业务 ────────────────────────────────────────────────────
    "alert_not_found": "告警不存在或已过期",
    "channel_error": "通道发送失败：{reason}",
    "alerts_or_index_required": "请提供 alerts 或 index 之一。",
    "too_many_alerts": "告警数超过上限：{reason}",
    "start_after_end": "开始时间晚于结束时间。",
    # ── 通用 ────────────────────────────────────────────────────
    "internal_error": "服务端出错：{reason}",
    "llm_error": "模型调用失败：{reason}",
    "llm_not_configured": "AI 模型尚未配置（{missing} 为空）。请到「AI 配置」页填写模型地址和模型名。",
    "llm_api_key_missing": "AI 模型的 API Key 尚未配置。请到「AI 配置」页填写，或设置环境变量 RST_COPILOT_LLM_API_KEY。",
    "search_failed": "Splunk 搜索失败：{reason}",
    "troubleshoot_bad_target": "无法排查「{value}」：请填写要查的索引、告警或搜索，名字里不能有通配符 *。",
    "deploy_rejected": "Splunk 拒绝了这条保存的搜索：{reason}",
    "noise_no_backup": "规则 {rule} 没有降噪备份，无法撤销",
    "advisor_no_backup": "保存的搜索「{savedsearch}」没有可回滚的备份（只有经本页应用过改写的搜索才有）",
    # ── 搜索命令（| copilot） ──────────────────────────────────────
    "cmd_unexpressible": "无法用只读 SPL 表达这个问题：{reason}",
    "cmd_spl_rejected": "生成的 SPL 被只读闸拒绝（{reason}）：{spl}",
    "cmd_spl_failed": "生成的 SPL 执行失败：{reason}；SPL：{spl}",
    "cmd_option_typo": "未知选项「{name}」——是想写 {option}= 吗？问题请放在引号里。",
    # ── 数据接入助手 ──────────────────────────────────────────────
    "onboard_no_sample": "index={index} sourcetype={sourcetype} 里没有取到样本事件。",
    "onboard_app_missing": "目标 app「{app}」不存在，无法写入配置。",
    "onboard_key_not_allowed": "{conf} 里有不允许写入的配置项：{keys}。这里只能写分行、时间戳、字段抽取、计算字段和别名，且每项只占一行。",
    "es_not_installed": "这台 Splunk 没有安装 Enterprise Security，无法写回 notable。",
    "notable_update_failed": "写回 ES notable 失败：{reason}",
    "notable_update_forbidden": "你的角色没有 ES 的 edit_notable_events 权限，无法写回 notable。请联系 Splunk 管理员。",
    "notable_ids_not_es": "这 {n} 个 ID 不是 ES notable 的格式（<guid>@@<索引>@@…），没有发给 ES。只能写回来自 ES notable 索引的告警。",
    "notable_id_invalid": "ES 不认这些 notable id（Invalid rule_id）。只能写回来自 ES notable 索引的告警。",
    "notable_update_none": "ES 没有更新任何 notable（{failed} 条失败）。ES 给出的原因：{reason}",
    "notable_update_partial": "ES 只更新了 {ok} 条 notable，另有 {failed} 条失败。ES 给出的原因：{reason}",
    "tickets_not_configured": "尚未配置工单系统，请到「对外通道 → 工单系统」填写 ServiceNow / Jira 连接。{reason}",
    "tickets_disabled": "工单集成已在 copilot.conf [tickets] 里关闭。",
    "ticket_auth_failed": "工单系统拒绝了凭据：{reason}",
    "ticket_create_failed": "开工单失败：{reason}",
    "update_failed": "在线更新失败：{reason}",
    "update_unsupported": "这台 Splunk 不支持应用内更新：{reason}",
    "update_disabled": "应用内更新已关闭：此安装包来自 Splunkbase，请在「管理应用」里更新",
    # ── 对外通道（copilot_channels） ──
    "channel_unknown": "未知渠道：{channel}（可选 {choices}）",
    "webhook_url_required": "webhook_url 不能为空",
    "webhook_url_https": "webhook_url 必须是 https",
    "webhook_url_no_host": "webhook_url 缺少主机名",
    "webhook_url_blocked_host": "webhook_url 主机被禁止（内网/元数据）：{host}",
    "webhook_url_private": "webhook_url 指向内网/保留地址：{host}",
    "slack_host_not_allowed": "Slack webhook 主机不在白名单：{host}（仅 {allowed}）",
    "dingtalk_host_not_allowed": "钉钉 webhook 主机不在白名单：{host}（仅 {allowed}）",
    "wecom_host_not_allowed": "企业微信 webhook 主机不在白名单：{host}（仅 {allowed}）",
    "teams_host_not_allowed": "Teams webhook 主机不在白名单：{host}",
    "recipients_required": "recipients 不能为空",
    "email_invalid": "邮箱地址非法：{address}",
    "smtp_host_required": "SMTP host 不能为空",
    "smtp_sender_invalid": "发件地址非法",
    "smtp_port_invalid": "SMTP port 必须是 1–65535 的整数",
    "smtp_security_invalid": "security 非法：{security}（可选 {choices}）",
    "channel_request_failed": "{channel} 请求失败：{reason}",
    "channel_http_error": "{channel} HTTP {status}",
    "channel_http_rejected": "{channel} HTTP {status}: {body}",
    "channel_redirect": "{channel} HTTP {status}: 端点发生跳转，未投递（跳转不被跟随）",
    "slack_rejected": "slack 拒绝：{body}",
    "channel_bad_json": "{channel} 返回不是 JSON：{body}",
    "channel_errcode": "{channel} errcode={errcode}: {errmsg}",
    "smtp_not_configured": "未配置发件服务器（SMTP host / 发件地址）",
    "smtp_error": "SMTP {smtp_code}: {smtp_error}",
    "email_send_failed": "邮件发送失败：{reason}",
    # ── 飞书（copilot_feishu） ──
    "feishu_host_not_allowed": "webhook_url 主机不在白名单：{host}（仅允许 {allowed}）",
    "feishu_not_bot_url": "webhook_url 不是飞书自定义机器人地址（缺 /open-apis/bot/v2/hook/）",
    "feishu_request_failed": "飞书请求失败：{reason}",
    "feishu_http_error": "飞书 HTTP {status}",
    "feishu_redirect": "飞书 HTTP {status}: 端点发生跳转，未投递",
    "feishu_http_rejected": "飞书 HTTP {status}: {body}",
    "feishu_errcode": "飞书 code={errcode} msg={errmsg}",
    # ── 通知配置（copilot_notify） ──
    "notify_config_busy": "另一个管理员正在保存通知配置，请稍后重试",
    "notify_periods_not_list": "periods 必须是数组",
    "notify_period_unknown": "未知周期：{period}（可选 {choices}）",
    "notify_name_required": "name 不能为空",
    "notify_threshold_invalid": "alert_severity_threshold 非法：{threshold}",
    "notify_hour_not_int": "hour 必须是整数",
    "notify_hour_range": "hour 必须在 0–23",
    "notify_tz_unknown": "未知时区：{tz}（请用 IANA 名称，如 Asia/Shanghai）",
    "settings_report_lang_invalid": "定时报告语言非法：{value}（可选 zh / en）",
    "settings_key_unknown": "未知设置项：{key}",
    "settings_masking_invalid": "脱敏模式非法：{value}（可选 {modes}）",
    "settings_tls_verify_invalid": "audit.tls_verify 只能是 true / false / 空",
    "settings_syslog_url_invalid": "syslog_url 须为 tcp://host:port 或 tls://host:port（不支持 UDP）",
    "settings_webhook_url_https": "audit.webhook_url 必须是 https",
    "embeddings_test_incomplete": "base_url / model / api_key 均需配置（密钥可留空复用 LLM 密钥）",
    "embeddings_test_failed": "嵌入调用失败：请检查地址 / 模型 / 密钥",
    "threatintel_endpoint_invalid": "威胁情报接口地址必须是 https:// 开头的完整地址，并包含指标占位符：{url}",
    "threatintel_host_private": "威胁情报只能访问公网服务，不能填写本机或内网地址：{host}",
    "threatintel_host_not_allowed": "接口地址的主机 {host} 不在允许的主机列表里（当前：{hosts}）",
    "threatintel_auth_header_invalid": "认证头名称只能包含字母、数字和 -：{value}",
    "threatintel_key_needed": "更换接口地址、允许的主机或认证头时，请重新填写 API Key，以免已保存的密钥被发到新地址",
    "audit_webhook_headers_needed": "更换审计 Webhook 地址时，请重新填写请求头（或清空），以免已保存的认证信息被发到新地址",
    "smtp_password_needed": "更换 SMTP 服务器或端口时，请重新填写密码，以免已保存的密码被发到新地址",
    "tickets_token_needed": "更换工单系统或地址时，请重新填写 API token，以免已保存的 token 被发到新地址",
    "delivery_not_found": "投递记录不存在：{id}",
    "delivery_in_flight": "该投递正在排队或发送中，不能重投",
    # ── 工单（copilot_tickets） ──
    "ticket_provider_invalid": "provider 非法：{provider}（可选 {choices}）",
    "ticket_base_url_https": "base_url 必须是 https://主机[/路径]",
    "ticket_host_not_allowed": "base_url 主机不在白名单：{host}（copilot.conf [tickets] allowed_hosts）",
    "ticket_username_required": "username 不能为空（ServiceNow 用户 / Jira Cloud 账号邮箱；只有 Jira Data Center 用个人访问令牌时可留空）",
    "ticket_project_key_invalid": "project_key 非法（Jira 项目键，如 SEC）",
    "ticket_table_invalid": "table 非法（ServiceNow 表名，小写字母、数字、下划线，如 incident）",
    "ticket_token_missing": "缺少 API token",
    "jira_no_issue_key": "Jira 未返回 issue key",
    "servicenow_no_sys_id": "ServiceNow 未返回 sys_id",
    "ticket_request_failed": "请求失败：{error}",
    "ticket_http_status": "HTTP {status}",
    "ticket_http_body": "HTTP {status}: {body}",
    "ticket_bad_json": "响应不是 JSON：{body}",
    # ── 在线更新（copilot_update） ──
    "update_manifest_bad_signature": "更新清单签名无效：{reason}",
    "update_manifest_wrong_app": "更新清单不属于本应用：{app_id}",
    "update_manifest_bad_version": "更新清单版本号无效：{version}",
    "update_manifest_no_package": "更新清单里没有 {kind} 包",
    "update_manifest_bad_package": "更新清单里的包信息无效",
    "update_response_too_large": "响应过大",
    "update_check_http": "检查更新失败：HTTP {status}",
    "update_source_unreachable": "无法连接更新源：{reason}",
    "update_download_http": "下载安装包失败（HTTP {status}）。可从 GitHub Releases 页面手动下载对应安装包，在「管理应用 → 从文件安装」中勾选「升级应用」后安装。",
    "update_download_oversize": "下载的文件比清单声明的大",
    "update_download_mismatch": "下载的文件与签名清单不符（大小或 sha256 不一致）",
    "update_nothing_newer": "当前没有可安装的新版本",
    "update_nothing_staged": "没有已下载待安装的新版本",
    "update_package_missing": "待安装的包不见了，请重新下载",
    "update_package_tampered": "待安装的包已被改动，请重新下载",
    "update_internal_error": "内部错误：{reason}",
    "update_job_running": "已有一个更新任务在进行",
    "update_install_failed": "Splunk 安装失败：{reason}",
    # ── 合规基线（copilot_baseline_core） ──
    "baseline_body_not_object": "请求体必须是 JSON 对象",
    "baseline_rule_id_invalid": "rule_id 需为 3-64 位的字母 / 数字 / . _ -",
    "baseline_title_required": "title（规则标题）不能为空",
    "baseline_severity_invalid": "severity 非法：{severity}，可选 {choices}",
    "baseline_judge_missing": "judge（判据）缺失",
    "baseline_operator_invalid": "operator 非法：{operator}，可选 {choices}",
    "baseline_query_required": "collect.query（采集查询）不能为空",
    "baseline_field_required": "operator={operator} 需要 judge.field（要读取的列名）",
    "baseline_expected_required": "operator={operator} 需要 judge.expected（期望值）",
    "baseline_eol_query_required": "operator=eol 需要 collect.query 采集 OS 版本",
    "baseline_query_not_read_only": "规则查询只能使用只读 SPL，也不能使用反引号宏：{reason}",
    "baseline_rule_invalid": "规则结构非法：{reason}",
    # ── 大模型 provider（copilot_providers / copilot_router） ──
    "provider_id_required": "provider id 不能为空",
    "provider_base_url_invalid": "base_url 不合法：{url}，必须是 http(s):// 开头的完整地址",
    "provider_base_url_required": "provider '{provider}' 的 base_url 不能为空",
    "provider_model_required": "provider '{provider}' 的 model 不能为空",
    "provider_api_key_missing": "provider '{provider}' 缺少 api_key（未提供且无已存密钥）",
    "test_url_needs_key": "更换地址（测试或保存）时请重新填写 API Key；不填写时只能使用已保存的地址 {saved}",
    "embeddings_max_chars_invalid": "单条输入上限必须是 1 到 {max} 之间的整数（留空 = 默认 8000）。",
    "llm_circuit_open": "LLM 服务连续多次失败，已暂时熔断，请稍候重试。",
    "llm_all_providers_failed": "所有 LLM provider 均失败：{attempts}",
    # ── 产品激活（copilot_license_handler） ──
    "license_key_empty": "请先粘贴 license key",
    "license_no_server_guid": "读不到 Splunk server GUID，无法绑定许可",
    "license_bundle_bad_json": ".lic 文件内容不是有效的 JSON，可能复制不完整，请重新下载或粘贴完整内容",
    "license_bundle_wrong_format": "这不是可识别的 .lic 许可文件（格式标记或版本不对），请上传许可服务器下发的 .lic",
    "license_bundle_wrong_product": "这个 .lic 是给其他产品（{app_id}）的，不能用于 RST AI Copilot",
    "license_bundle_no_token": ".lic 文件里没有许可令牌，请重新获取",
    "machine_id_missing_container": "容器里没有 machine-id，离线证无法绑定到这台机器",
    "license_not_in_open_source": "开源版不含许可模块，无需激活。企业版功能请安装官方安装包",
    "license_store_failed": "许可写入 storage/passwords 失败",
    # ── License 校验失败的原因（{reason}；见 license_reason_code） ──
    "license_reason_clock_rollback": "检测到系统时钟被回拨，请把时钟调回正确时间",
    "license_reason_expired": "许可已过期",
    "license_reason_revoked": "许可已被吊销，请联系支持获取替换许可",
    "license_reason_wrong_server": "许可绑定的是另一台 Splunk 服务器（server GUID 不符）",
    "license_reason_wrong_host": "离线许可绑定的是另一台主机，不能在本机使用，请为本机申请新的离线许可",
    "license_reason_session_wrong_host": "在线会话令牌绑定的是另一台机器（硬件指纹不符），许可不能迁移",
    "license_reason_session_wrong_license": "在线会话令牌是签给另一份许可的，不能为这份许可作保",
    "license_reason_session_invalid": "本机缓存的在线会话令牌无效，请重新在线激活",
    "license_reason_bad_receipt": "许可服务器的回复没有可信的签名回执（缺失、格式不对或与本次请求不符）",
    "license_reason_wrong_product": "这份许可是给其他产品的",
    "license_reason_too_old": "许可版本过旧，请申请新的许可",
    "license_reason_future_issue": "许可签发时间晚于本机当前时间，请检查系统时钟",
    "license_reason_bad_signature": "许可签名校验失败",
    "license_reason_malformed": "许可内容格式不对或不完整，请重新粘贴完整的许可",
    "license_reason_unsupported_type": "不支持的许可类型，请申请新的许可",
    "license_reason_not_offline": "这不是离线许可，请走在线激活",
    "license_reason_no_public_key": "本应用没有可用的许可公钥，无法校验",
    "license_reason_no_fingerprint": "读不到本机硬件指纹，无法校验离线许可",
    "license_reason_unavailable": "许可校验暂时不可用，请稍后重试",
    "license_reason_unknown": "原因未知",
    "license_reason_not_replaced": "许可服务器没有激活这份许可（{error}）。原来的许可没有改动",
    "license_reason_sdk_import_failed": "许可 SDK 加载失败（{error}）",
    # ── 通用兜底 ──
    "internal_error_logged": "服务器内部错误（详见 splunkd 日志）",
}


# Raw English reasons from the license SDK (rstlic_verifier / rstlic_splunk_verifier)
# -> reason code. First substring match wins, so specific markers go first.
# Display only: what is checked and when it fails stays in the SDK / gate.
_LICENSE_REASONS: tuple[tuple[str, str], ...] = (
    ("License has expired", "license_reason_expired"),
    ("License has been revoked", "license_reason_revoked"),
    ("License is for server", "license_reason_wrong_server"),
    ("Offline license is bound to a different host", "license_reason_wrong_host"),
    ("session token is bound to a different machine", "license_reason_session_wrong_host"),
    ("session token was issued for a different license", "license_reason_session_wrong_license"),
    ("not a session token", "license_reason_session_invalid"),
    ("carries no signed receipt", "license_reason_bad_receipt"),
    ("license server receipt", "license_reason_bad_receipt"),
    ("License is for product", "license_reason_wrong_product"),
    ("License version too old", "license_reason_too_old"),
    ("License is too old", "license_reason_too_old"),
    ("issue_date is in the future", "license_reason_future_issue"),
    ("RSA-PSS signature verification failed", "license_reason_bad_signature"),
    ("Unsupported license_type", "license_reason_unsupported_type"),
    ("Not an offline license", "license_reason_not_offline"),
    ("no public keys configured", "license_reason_no_public_key"),
    ("no trusted public key", "license_reason_no_public_key"),
    ("failed to load public key", "license_reason_no_public_key"),
    ("public key is not RSA", "license_reason_no_public_key"),
    ("host_fingerprint is required", "license_reason_no_fingerprint"),
    ("License verification temporarily unavailable", "license_reason_unavailable"),
    ("Invalid license format", "license_reason_malformed"),
    ("token must ", "license_reason_malformed"),
    ("payload is not", "license_reason_malformed"),
    ("signature base64 decode failed", "license_reason_malformed"),
    ("License missing", "license_reason_malformed"),
    ("Invalid expiry_date format", "license_reason_malformed"),
    ("is not a valid ISO datetime", "license_reason_malformed"),
    ("must be a non-empty string", "license_reason_malformed"),
    ("License version must be an integer", "license_reason_malformed"),
    ("missing its host binding", "license_reason_malformed"),
)


def license_reason_code(raw: str) -> str | None:
    """Reason code for a known license-SDK failure text, None when unknown
    (the caller then shows the raw text)."""
    raw = str(raw or "")
    if raw.strip() in ("", "unknown"):
        return "license_reason_unknown"
    for marker, code in _LICENSE_REASONS:
        if marker in raw:
            return code
    return None


class CodedError(Exception):
    """带码的库层错误。code 必须在 MESSAGES 里；str() 是中文 detail。"""

    def __init__(self, code: str, **params):
        if code not in MESSAGES:
            raise KeyError(f"unknown api error code: {code}")
        self.code = code
        self.params = {k: v for k, v in params.items() if v is not None}
        self.detail = MESSAGES[code].format(**self.params)
        super().__init__(self.detail)


class CodedValueError(CodedError, ValueError):
    """校验类错误：调用方原来 `except ValueError` 的地方照样接得住。"""


def coded_fields(exc: BaseException, fallback_code: str = "") -> dict:
    """{error, error_code, error_params} for errors that travel as DATA (a
    background job's state file, a status field) rather than as an exception
    the handler base can recode. `error` stays the zh text; the UI translates
    by code. An uncoded exception gets `fallback_code` with reason=str(exc)
    (or no code at all when no fallback is given)."""
    if isinstance(exc, CodedError):
        return {"error": exc.detail, "error_code": exc.code, "error_params": exc.params}
    if fallback_code:
        params = {"reason": str(exc)}
        return {"error": MESSAGES[fallback_code].format(**params), "error_code": fallback_code,
                "error_params": params}
    return {"error": str(exc)}



def render(code: str, params: dict | None = None, lang: str = "zh") -> str:
    """MESSAGES[code] in `lang`. English comes from copilot_coded_en (generated
    from the UI's errors.ts); a code without an English line stays Chinese.
    A wrapped coded reason (recode's reason_code) is translated too, like the UI."""
    params = dict(params or {})
    if lang == "en":
        from copilot_coded_en import FEATURE_NAMES_EN, MESSAGES_EN
        if code in MESSAGES_EN:
            rc = params.get("reason_code")
            if rc in MESSAGES_EN:
                params["reason"] = render(rc, params.get("reason_params"), "en")
            # {feature} arrives as the zh display name; the id maps to the English one.
            fname = FEATURE_NAMES_EN.get(params.get("feature_id"))
            if fname:
                params["feature"] = fname
            return MESSAGES_EN[code].format(**params)
    return MESSAGES[code].format(**params)


def exc_message(exc: BaseException, lang: str = "zh") -> str:
    """User text for an exception: coded (ApiError / CodedError) → render in
    `lang`; anything else → its detail or str()."""
    code = getattr(exc, "code", None)
    if isinstance(code, str) and code in MESSAGES:
        return render(code, getattr(exc, "params", None), lang)
    return getattr(exc, "detail", None) or str(exc)[:300]

def demo() -> None:
    e = CodedValueError("alert_not_found", id="x")
    assert isinstance(e, ValueError) and e.code == "alert_not_found" and str(e) == MESSAGES["alert_not_found"]
    try:
        CodedError("no_such_code")
    except KeyError:
        pass
    else:
        raise AssertionError("unknown code must be loud")
    print("copilot_coded demo ok")


if __name__ == "__main__":
    demo()
