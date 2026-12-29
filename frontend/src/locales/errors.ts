// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 后端错误码的英文文案。
 *
 * 中文这一半不在这里 —— 后端的响应体里已经带着渲染好的中文 `detail`，那是唯一
 * 真源（`bin/copilot_api_errors.py` 的 MESSAGES）。同一句话抄两遍，早晚会有一遍过期。
 * 所以这张表只回答一个问题：英文界面下这个码该说什么。
 *
 * 响应体长这样：
 *   { detail: "用户 alice 不存在。", code: "user_not_found", params: { name: "alice" } }
 *
 * 没带码的老错误（splunkd 自己的 4xx、ArgValidationException）照旧显示
 * `detail` —— 翻不了总比空白强。老写法 `internal_error: …` 由 core.ts 切成
 * code + params.reason 送进来。
 *
 * 搜索命令（| copilot、| splexplain）的英文报错也用这张表：改完跑
 * `python scripts/gen_coded_en.py` 重新生成 bin/copilot_coded_en.py（测试会盯着）。
 */
import { getLang, type Lang } from '@/lib/i18n'
import { upgradeCopy } from '@/locales/upgrade'
import { libCopy } from '@/locales/lib'

export const errorEn: Record<string, string> = {
  // 授权 / 限流
  forbidden: 'Your role lacks the {capability} capability. Ask a Splunk administrator to assign a role.',
  read_only: 'A read-only role cannot make changes. Ask an administrator.',
  rate_limited: 'Too many requests. Retry in about {seconds} seconds (limit {rate}/min per user).',
  state_kind_reserved: 'kind={kind} is reserved and cannot be written or deleted directly.',
  kv_unavailable: 'The KV Store is not available right now (common right after splunkd restarts). Try again in a moment.',
  // License
  license_required: 'No license installed. Activate one under Settings → License.',
  license_invalid: 'The license is invalid: {reason}',
  license_expired: 'The license has expired and the service is locked. Contact sales to renew.',
  license_revoked: 'The license has been revoked. Contact sales.',
  license_host_mismatch:
    'This offline license is bound to a different host and cannot be used here. See Settings → License.',
  license_offline_grace_expired:
    'The license server has been unreachable for too long and the offline grace period is used up. Check connectivity to the license server.',
  license_node_limit_reached:
    'The license server refused to activate this host: this license’s node limit ({max_nodes}) is used up (each search head cluster member counts as a node). Contact support to raise the limit, or deactivate a host that is no longer used.',
  license_check_failed: 'The license could not be checked: {reason}',
  license_unavailable: 'The license SDK is unavailable: {reason}',
  machine_id_unreadable: 'Cannot read the hardware identity of this host: {reason}',
  license_terms_not_accepted: 'Read and accept the Commercial License Agreement v{version} before activating a license.',
  license_terms_unavailable:
    'Cannot record your acceptance of the Commercial License Agreement right now (KV Store or identity lookup failed, common right after splunkd restarts). The license was not installed; try again in a moment.',
  license_activate_failed: 'License activation failed: {reason}',
  license_activate_error: 'License activation error: {reason}',
  license_deactivate_error: 'License deactivation error: {reason}',
  feature_sealed:
    '“{feature}” is an Enterprise feature. It needs an Enterprise license: import one under Settings → License.',
  engine_locked:
    '“{feature}” is included in your license, but its engine cannot be enabled on this host. Refresh the license under Settings → License; if that does not help, contact support.',
  // 业务
  alert_not_found: 'The alert does not exist or has expired.',
  channel_error: 'Sending through the channel failed: {reason}',
  alerts_or_index_required: 'Provide either alerts or an index.',
  too_many_alerts: 'Too many alerts: {reason}',
  start_after_end: 'The start time is after the end time.',
  // 通用
  internal_error: 'Server error: {reason}',
  llm_error: 'The model call failed: {reason}',
  llm_not_configured: 'The AI model is not configured yet ({missing} empty). Fill in the model endpoint and model name on the AI settings page.',
  llm_api_key_missing: 'The AI model API key is not configured. Set it on the AI settings page, or set the RST_COPILOT_LLM_API_KEY environment variable.',
  search_failed: 'The Splunk search failed: {reason}',
  troubleshoot_bad_target: 'Cannot troubleshoot "{value}": give the index, alert or search to look at. Names cannot contain the wildcard *.',
  deploy_rejected: 'Splunk rejected this saved search: {reason}',
  noise_no_backup: 'No noise-reduction backup for rule {rule}; nothing to revert',
  advisor_no_backup: 'Saved search "{savedsearch}" has no backup to revert to (only searches rewritten from this page have one).',
  // 搜索命令（| copilot）
  cmd_unexpressible: 'This question cannot be expressed as read-only SPL: {reason}',
  cmd_spl_rejected: 'The read-only guard rejected the generated SPL ({reason}): {spl}',
  cmd_spl_failed: 'The generated SPL failed to run: {reason}; SPL: {spl}',
  cmd_option_typo: 'Unknown option "{name}" — did you mean {option}=? Put the question in quotes.',
  // 数据接入助手
  onboard_no_sample: 'No sample events found in index={index} sourcetype={sourcetype}.',
  onboard_app_missing: 'Target app "{app}" does not exist; nothing was written.',
  onboard_key_not_allowed: '{conf} contains settings that cannot be written here: {keys}. Only line breaking, timestamps, field extractions, calculated fields and aliases are allowed, one line each.',
  es_not_installed: 'Enterprise Security is not installed on this Splunk, so notables cannot be updated.',
  notable_update_failed: 'Writing back to the ES notable failed: {reason}',
  notable_update_forbidden: 'Your role lacks the ES edit_notable_events capability, so notables cannot be updated. Ask a Splunk administrator.',
  notable_ids_not_es: 'At least one ID is not an ES notable ID (<guid>@@<index>@@…), so nothing was sent to ES. Only alerts from the ES notable index can be written back.',
  notable_id_invalid: 'ES rejected these notable IDs (Invalid rule_id). Only alerts from the ES notable index can be written back.',
  notable_update_none: 'ES updated no notables ({failed} failed). Reason from ES: {reason}',
  notable_update_partial: 'ES updated only {ok} notables; {failed} failed. Reason from ES: {reason}',
  tickets_not_configured: 'No ticketing system configured. Fill in the ServiceNow / Jira connection under Outbound channels → Ticketing. {reason}',
  tickets_disabled: 'Ticketing is switched off in copilot.conf [tickets].',
  ticket_auth_failed: 'The ticketing system rejected the credentials: {reason}',
  ticket_create_failed: 'Creating the ticket failed: {reason}',
  update_failed: 'Online update failed: {reason}',
  update_unsupported: 'In-app update is not available on this Splunk: {reason}',
  update_disabled: 'In-app update is off: this package comes from Splunkbase. Update it from Manage Apps.',
  // 对外通道（copilot_channels）
  channel_unknown: 'Unknown channel: {channel} (choose from {choices}).',
  webhook_url_required: 'webhook_url is required.',
  webhook_url_https: 'webhook_url must use https.',
  webhook_url_no_host: 'webhook_url has no host name.',
  webhook_url_blocked_host: 'webhook_url host is not allowed (internal / metadata): {host}',
  webhook_url_private: 'webhook_url points to an internal or reserved address: {host}',
  slack_host_not_allowed: 'The Slack webhook host is not allowed: {host} (only {allowed}).',
  dingtalk_host_not_allowed: 'The DingTalk webhook host is not allowed: {host} (only {allowed}).',
  wecom_host_not_allowed: 'The WeCom webhook host is not allowed: {host} (only {allowed}).',
  teams_host_not_allowed: 'The Teams webhook host is not allowed: {host}',
  recipients_required: 'At least one recipient is required.',
  email_invalid: 'Invalid email address: {address}',
  smtp_host_required: 'SMTP host is required.',
  smtp_sender_invalid: 'Invalid sender address.',
  smtp_port_invalid: 'SMTP port must be an integer from 1 to 65535.',
  smtp_security_invalid: 'Invalid security setting: {security} (choose from {choices}).',
  channel_request_failed: '{channel} request failed: {reason}',
  channel_http_error: '{channel} returned HTTP {status}.',
  channel_http_rejected: '{channel} returned HTTP {status}: {body}',
  channel_redirect: '{channel} returned HTTP {status}: the endpoint redirected, so nothing was delivered (redirects are not followed).',
  slack_rejected: 'Slack rejected the message: {body}',
  channel_bad_json: '{channel} did not return JSON: {body}',
  channel_errcode: '{channel} errcode={errcode}: {errmsg}',
  smtp_not_configured: 'No outgoing mail server is configured (SMTP host / sender address).',
  smtp_error: 'SMTP {smtp_code}: {smtp_error}',
  email_send_failed: 'Sending the email failed: {reason}',
  // 飞书（copilot_feishu）
  feishu_host_not_allowed: 'The Feishu webhook host is not allowed: {host} (only {allowed}).',
  feishu_not_bot_url: 'webhook_url is not a Feishu custom-bot address (missing /open-apis/bot/v2/hook/).',
  feishu_request_failed: 'Feishu request failed: {reason}',
  feishu_http_error: 'Feishu returned HTTP {status}.',
  feishu_redirect: 'Feishu returned HTTP {status}: the endpoint redirected, so nothing was delivered.',
  feishu_http_rejected: 'Feishu returned HTTP {status}: {body}',
  feishu_errcode: 'Feishu code={errcode} msg={errmsg}',
  // 通知配置（copilot_notify）
  notify_config_busy: 'Another administrator is saving the notification settings. Try again in a moment.',
  notify_periods_not_list: 'periods must be a list.',
  notify_period_unknown: 'Unknown period: {period} (choose from {choices}).',
  notify_name_required: 'A name is required.',
  notify_threshold_invalid: 'Invalid alert_severity_threshold: {threshold}',
  notify_hour_not_int: 'hour must be an integer.',
  notify_hour_range: 'hour must be between 0 and 23.',
  notify_tz_unknown: 'Unknown time zone: {tz} (use an IANA name such as Asia/Shanghai).',
  settings_report_lang_invalid: 'Invalid scheduled report language: {value} (choose zh or en).',
  settings_key_unknown: 'Unknown setting: {key}',
  settings_masking_invalid: 'Invalid masking mode: {value} (choose one of {modes}).',
  settings_tls_verify_invalid: 'audit.tls_verify must be true, false or empty.',
  settings_syslog_url_invalid: 'The syslog URL must be tcp://host:port or tls://host:port (UDP is not supported).',
  settings_webhook_url_https: 'The audit webhook URL must use https.',
  embeddings_test_incomplete: 'Base URL, model and API key are all required (leave the key blank to reuse the LLM key).',
  embeddings_test_failed: 'The embeddings call failed: check the URL, model and key.',
  threatintel_endpoint_invalid: 'The threat-intel endpoint must be a full https:// URL that contains the indicator placeholder: {url}',
  threatintel_host_private: 'Threat intel can only reach public services, not this host or a private address: {host}',
  threatintel_host_not_allowed: 'The endpoint host {host} is not in the allowed hosts list (currently: {hosts})',
  threatintel_auth_header_invalid: 'The auth header name may only contain letters, digits and -: {value}',
  threatintel_key_needed: 'Re-enter the API key when you change the endpoint, allowed hosts or auth header, so the saved key is not sent to a new address.',
  audit_webhook_headers_needed: 'Re-enter (or clear) the request headers when you change the audit webhook URL, so the saved credentials are not sent to a new address.',
  smtp_password_needed: 'Re-enter the password when you change the SMTP host or port, so the saved password is not sent to a new address.',
  tickets_token_needed: 'Re-enter the API token when you change the ticket system or its URL, so the saved token is not sent to a new address.',
  delivery_not_found: 'Delivery record not found: {id}',
  delivery_in_flight: 'This delivery is queued or being sent; it cannot be resent now.',
  // 工单（copilot_tickets）
  ticket_provider_invalid: 'Invalid provider: {provider} (choose from {choices}).',
  ticket_base_url_https: 'base_url must be https://host[/path].',
  ticket_host_not_allowed: 'The base_url host is not allowed: {host} (copilot.conf [tickets] allowed_hosts).',
  ticket_username_required: 'username is required (the ServiceNow user / Jira Cloud account email; leave it blank only for a Jira Data Center personal access token).',
  ticket_project_key_invalid: 'Invalid project_key (a Jira project key such as SEC).',
  ticket_table_invalid: 'Invalid table (a ServiceNow table name: lowercase letters, digits, underscores, e.g. incident).',
  ticket_token_missing: 'The API token is missing.',
  jira_no_issue_key: 'Jira did not return an issue key.',
  servicenow_no_sys_id: 'ServiceNow did not return a sys_id.',
  ticket_request_failed: 'Request failed: {error}',
  ticket_http_status: 'HTTP {status}',
  ticket_http_body: 'HTTP {status}: {body}',
  ticket_bad_json: 'The response is not JSON: {body}',
  // 在线更新（copilot_update）
  update_manifest_bad_signature: 'The update manifest signature is invalid: {reason}',
  update_manifest_wrong_app: 'The update manifest is for another app: {app_id}',
  update_manifest_bad_version: 'The update manifest has an invalid version: {version}',
  update_manifest_no_package: 'The update manifest has no {kind} package.',
  update_manifest_bad_package: 'The package entry in the update manifest is invalid.',
  update_response_too_large: 'The response is too large.',
  update_check_http: 'Checking for updates failed: HTTP {status}',
  update_source_unreachable: 'Cannot reach the update source: {reason}',
  update_download_http: 'Downloading the package failed (HTTP {status}). Download it from the GitHub Releases page and install it from Manage Apps > Install app from file with "Upgrade app" checked.',
  update_download_oversize: 'The download is larger than the manifest says.',
  update_download_mismatch: 'The download does not match the signed manifest (size or sha256 differs).',
  update_nothing_newer: 'There is no newer version to install.',
  update_nothing_staged: 'No downloaded update is waiting to be installed.',
  update_package_missing: 'The staged package is gone. Download it again.',
  update_package_tampered: 'The staged package has changed. Download it again.',
  update_internal_error: 'Internal error: {reason}',
  update_job_running: 'An update is already in progress.',
  update_install_failed: 'Splunk could not install the package: {reason}',
  // 合规基线（copilot_baseline_core）
  baseline_body_not_object: 'The request body must be a JSON object.',
  baseline_rule_id_invalid: 'rule_id must be 3-64 characters of letters, digits, \'.\', \'_\' or \'-\'.',
  baseline_title_required: 'title (the rule title) is required.',
  baseline_severity_invalid: 'Invalid severity: {severity}; choose from {choices}.',
  baseline_judge_missing: 'judge (the verdict criteria) is missing.',
  baseline_operator_invalid: 'Invalid operator: {operator}; choose from {choices}.',
  baseline_query_required: 'collect.query (the collection query) is required.',
  baseline_field_required: 'operator={operator} needs judge.field (the column to read).',
  baseline_expected_required: 'operator={operator} needs judge.expected (the expected value).',
  baseline_eol_query_required: 'operator=eol needs a collect.query that collects the OS version.',
  baseline_query_not_read_only: 'Rule queries must be read-only SPL without backtick macros: {reason}',
  baseline_rule_invalid: 'The rule structure is invalid: {reason}',
  // 大模型 provider（copilot_providers / copilot_router）
  provider_id_required: 'A provider id is required.',
  provider_base_url_invalid: 'Invalid base_url: {url}. It must be a full address starting with http(s)://.',
  provider_base_url_required: 'Provider \'{provider}\' needs a base_url.',
  provider_model_required: 'Provider \'{provider}\' needs a model.',
  provider_api_key_missing: 'Provider \'{provider}\' has no api_key (none given and none stored).',
  test_url_needs_key: 'To test or save a different address, re-enter the API key. Without one, only the saved address can be used: {saved}',
  embeddings_max_chars_invalid: 'Max input length must be a whole number from 1 to {max} (blank = default 8000).',
  llm_circuit_open: 'The LLM service failed several times in a row and is paused for now (circuit open). Try again shortly.',
  llm_all_providers_failed: 'Every LLM provider failed: {attempts}',
  // 产品激活（copilot_license_handler）
  license_key_empty: 'Paste a license key first.',
  license_no_server_guid: 'The Splunk server GUID cannot be read, so the license cannot be bound.',
  license_bundle_bad_json: 'The .lic file is not valid JSON. It may be incomplete; download it again or paste the full content.',
  license_bundle_wrong_format: 'This is not a recognized .lic license file (wrong format marker or version). Use the .lic issued by the license server.',
  license_bundle_wrong_product: 'This .lic was issued for another product ({app_id}) and cannot be used with RST AI Copilot.',
  license_not_in_open_source: 'The open-source edition has no license module and needs no activation. Install the official package for Enterprise features',
  license_bundle_no_token: 'The .lic file contains no license token. Request a new one.',
  machine_id_missing_container: 'The container has no machine-id, so an offline license cannot be bound to this host.',
  license_store_failed: 'Saving the license to storage/passwords failed.',
  // License failure reasons ({reason} of license_invalid / license_activate_failed …)
  license_reason_clock_rollback: 'the system clock was set back. Set it to the correct time',
  license_reason_expired: 'the license has expired',
  license_reason_revoked: 'the license has been revoked. Contact support for a replacement',
  license_reason_wrong_server: 'the license is for a different Splunk server (server GUID mismatch)',
  license_reason_wrong_host:
    'the offline license is bound to a different host and cannot be used on this machine. Request a new offline license for this host',
  license_reason_session_wrong_host:
    'the online session token is bound to a different machine (hardware fingerprint mismatch). Licenses are not portable',
  license_reason_session_wrong_license: 'the online session token was issued for a different license and cannot vouch for this one',
  license_reason_session_invalid: 'the online session token cached on this host is not valid. Activate online again',
  license_reason_bad_receipt: 'the license server reply has no trustworthy signed receipt (missing, malformed or not matching this request)',
  license_reason_wrong_product: 'the license is for a different product',
  license_reason_too_old: 'the license version is too old. Request an updated license',
  license_reason_future_issue: 'the license issue date is later than this host’s clock. Check the system clock',
  license_reason_bad_signature: 'the license signature does not verify',
  license_reason_malformed: 'the license is malformed or incomplete. Paste the complete license again',
  license_reason_unsupported_type: 'unsupported license type. Request an updated license',
  license_reason_not_offline: 'this is not an offline license. Use online activation',
  license_reason_no_public_key: 'this app has no usable license public key, so the license cannot be verified',
  license_reason_no_fingerprint: 'the hardware fingerprint of this host cannot be read, so the offline license cannot be verified',
  license_reason_unavailable: 'license verification is temporarily unavailable. Try again later',
  license_reason_unknown: 'unknown reason',
  license_reason_not_replaced:
    'the license server did not activate this license ({error}). The installed license was not changed',
  license_reason_sdk_import_failed: 'the license SDK failed to load ({error})',
  // 通用兜底
  internal_error_logged: 'Internal server error (details are in splunkd.log).',
}

interface ApiErrorBody {
  detail?: unknown
  code?: unknown
  params?: unknown
}

function fill(template: string, params: Record<string, unknown>): string {
  return template.replace(/\{(\w+)\}/g, (whole, key: string) =>
    key in params ? String(params[key]) : whole,
  )
}

/**
 * 后端错误的可读文案。中文直接用后端发来的 `detail`；英文按码取模板，
 * 取不到就退回 `detail` —— 少一条翻译不该让界面变哑巴。默认界面语言。
 */
export function apiErrorMessage(body: unknown, fallback = '', lang: Lang = getLang()): string {
  const b = (typeof body === 'object' && body ? body : {}) as ApiErrorBody
  const detail = typeof b.detail === 'string' ? b.detail : fallback
  // A model reply cut off by max_tokens: the raw reason is an English library
  // message in both UIs; say what to do instead, in the UI language.
  const rawReason = String((b.params as Record<string, unknown> | undefined)?.reason ?? detail)
  if (b.code === 'llm_error' && rawReason.includes('output truncated at max_tokens=')) {
    return libCopy[lang][rawReason.includes('cannot be switched off') ? 'friendlyTruncatedAlwaysThinks' : 'friendlyTruncated']
  }
  if (lang === 'zh') return detail
  const code = typeof b.code === 'string' ? b.code : ''
  const template = errorEn[code]
  if (!template) return detail
  // 拷一份再改：直接写回去的话，同一个响应体读第二次拿到的是已经翻过的值。
  const params = {
    ...((typeof b.params === 'object' && b.params ? b.params : {}) as Record<string, unknown>),
  }
  // A coded library error wrapped in this one's {reason}: translate it first
  // (copilot_api_errors.recode puts it in reason_code / reason_params).
  const inner = typeof params.reason_code === 'string' ? errorEn[params.reason_code] : undefined
  if (inner) {
    const rp = params.reason_params
    params.reason = fill(inner, (typeof rp === 'object' && rp ? rp : {}) as Record<string, unknown>)
  }
  // {feature} arrives as the zh display name; the id maps to the English one.
  const fid = params.feature_id
  const fname = typeof fid === 'string' ? (upgradeCopy.en as Record<string, string>)[`fName_${fid}`] : undefined
  if (fname) params.feature = fname
  return fill(template, params)
}
