// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 系统设置（copilot_settings handler `?section=system` / `op=system_save` →
 * bin/copilot_system_settings.py → local/copilot.conf）。函数名与形状照 Elastic 版
 * api.ts 的 getSettings / saveSettings / maskingInfo：读全量、写差量，已存的
 * 密文以 `<set · N chars>` 占位回传（settingsDiff 不会把它写回去）。
 *
 * Elastic 版的 ES 连接键（es.*）、在线更新（releaseStatus / releaseDownload）这里没有：
 * Splunk 连接隐式，版本只读 app.conf。
 */
import type { ReleaseNote } from '@/lib/release-notes'
import { getJson, parseJson, postForm, readEntry } from './core'

export const SYSTEM_SETTING_KEYS = [
  'index_whitelist',
  'masking_mode',
  'audit.syslog_url',
  'audit.webhook_url',
  'audit.webhook_headers',
  'audit.tls_verify',
  'reports.language',
  'threat_intel.enabled',
  'threat_intel.endpoint',
  'threat_intel.allowed_hosts',
  'threat_intel.auth_header',
  'threat_intel.api_key',
  'threat_intel.allow_cloud_egress',
] as const

export type SystemSettingKey = (typeof SYSTEM_SETTING_KEYS)[number]

function pickStrings(c: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(c)) if (typeof v === 'string') out[k] = v
  return out
}

export async function getSettings(): Promise<{ settings: Record<string, string> }> {
  return { settings: pickStrings(readEntry(await getJson('copilot_settings', { section: 'system' }))) }
}

export async function saveSettings(
  req: Record<string, string | boolean>,
): Promise<{ settings: Record<string, string> }> {
  const c = readEntry(
    await postForm('copilot_settings', { name: 'system', op: 'system_save', settings: JSON.stringify(req) }),
  )
  return { settings: pickStrings(c) }
}

/** 脱敏三档：Splunk 版三档都可用（无按许可分档），current 取已解析的生效值。 */
export async function maskingInfo(): Promise<{ current_mode: string; available_modes: string[] }> {
  const { settings } = await getSettings()
  return {
    current_mode: settings.masking_mode || 'cloud',
    available_modes: (settings.masking_modes || 'cloud,private,airgapped').split(',').filter(Boolean),
  }
}

/** 「版本」卡：当前版本 + build（来自 app.conf）。 */
export async function appVersion(): Promise<{ version: string; build: string }> {
  const { settings } = await getSettings()
  return { version: settings['app.version'] || '', build: settings['app.build'] || '' }
}

/* ---------------- 在线更新（copilot_update handler，admin） ---------------- */

export type UpdateJob = {
  phase: 'downloading' | 'backing_up' | 'ready' | 'installed' | 'failed'
  version?: string
  bytes?: number
  total?: number
  error?: string
  /** Code + params for `error` (copilot_coded.coded_fields); translate with apiErrorMessage. */
  error_code?: string
  error_params?: Record<string, unknown>
  backup?: string
}

export type UpdateStatus = {
  current: string
  variant: 'fallback' | 'selfcontained'
  /** 不能应用内更新的环境：Splunk Cloud / 搜索头集群成员 / Splunkbase 包（[update] enabled 非 1）。 */
  blocked: 'cloud' | 'shc' | 'splunkbase' | null
  job: UpdateJob | null
  /** GitHub 上最新的签名清单；`none` = 最新 Release 还没签清单。 */
  offer: { version: string; newer: boolean; size: number; notes?: ReleaseNote[]; none?: undefined } | { none: true } | null
  check_error: string | null
  check_error_code?: string | null
  check_error_params?: Record<string, unknown> | null
}

/** 一次更新。method=package：不是在应用里点的（管理应用上传、命令行或 deployer），操作人未知。 */
export type UpdateRecord = {
  from: string
  to: string
  /** epoch 秒 */
  at: number
  result: 'success' | 'failed' | 'rolled_back'
  user: string
  method: 'online' | 'package'
  error?: string
  error_code?: string
  error_params?: Record<string, unknown>
  notes: ReleaseNote[]
}

export type UpdateHistory = {
  records: UpdateRecord[]
  /** 还没有记录时：当前及之前共三个版本的说明。 */
  recent: ReleaseNote[]
  /** 更新后还没有管理员点过「知道了」。 */
  notice: { from: string; to: string; notes: ReleaseNote[] } | null
}

export async function updateHistory(): Promise<UpdateHistory> {
  const h = parseJson<UpdateHistory>(readEntry(await getJson('copilot_update', { view: 'history' })).history)
  if (!h) throw new Error('bad copilot_update response')
  return h
}

export async function updateAcknowledge(to: string): Promise<void> {
  await postForm('copilot_update', { op: 'ack', to })
}

function toUpdateStatus(resp: unknown): UpdateStatus {
  const s = parseJson<UpdateStatus>(readEntry(resp).status)
  if (!s) throw new Error('bad copilot_update response')
  return s
}

/** `check=false`：跳过 GitHub 往返，轮询下载进度时用。 */
export async function updateStatus(check = true): Promise<UpdateStatus> {
  return toUpdateStatus(await getJson('copilot_update', check ? undefined : { check: '0' }))
}

export async function updateDownload(): Promise<UpdateStatus> {
  return toUpdateStatus(await postForm('copilot_update', { op: 'download' }))
}

export async function updateInstall(): Promise<UpdateStatus> {
  return toUpdateStatus(await postForm('copilot_update', { op: 'install' }))
}

export async function updateRestart(): Promise<void> {
  await postForm('copilot_update', { op: 'restart' })
}

/* ---------------- MCP 接入（copilot_mcp handler，admin） ---------------- */

export type McpToken = {
  id: string
  name: string
  role: 'viewer' | 'analyst' | 'admin'
  issuer: string
  created_at: number
  last_used_at: number
  calls: number
  revoked: boolean
}

export type McpStatus = {
  enabled: boolean
  bind: string
  port: number
  url: string
  input_enabled: boolean | null
  alive: boolean
  tokens: McpToken[]
  calls_total: number
  /** Low-privilege Splunk account the index tools run as (display name). */
  search_account: string
  /** Whether its auth token is stored. The index tools are off until true. */
  search_configured: boolean
}

function toMcpStatus(c: Record<string, unknown>): McpStatus {
  const j = <T,>(v: unknown, d: T): T => {
    if (typeof v !== 'string') return (v as T) ?? d
    try { return JSON.parse(v) as T } catch { return d }
  }
  return {
    enabled: j<boolean>(c.enabled, false),
    bind: String(c.bind ?? '127.0.0.1'),
    port: Number(c.port ?? 18100),
    url: String(c.url ?? ''),
    input_enabled: j<boolean | null>(c.input_enabled, null),
    alive: j<boolean>(c.alive, false),
    tokens: j<McpToken[]>(c.tokens, []),
    calls_total: Number(c.calls_total ?? 0),
    search_account: String(c.search_account ?? ''),
    search_configured: j<boolean>(c.search_configured, false),
  }
}

export async function mcpStatus(): Promise<McpStatus> {
  return toMcpStatus(readEntry(await getJson('copilot_mcp')))
}

/** 签发令牌：明文只在这次响应里出现一次。 */
export async function mcpIssueToken(name: string, role: McpToken['role']): Promise<McpStatus & { token: string }> {
  const c = readEntry(await postForm('copilot_mcp', { op: 'issue_token', token_name: name, role }))
  return { ...toMcpStatus(c), token: String(c.token ?? '') }
}

export async function mcpRevokeToken(id: string): Promise<McpStatus> {
  return toMcpStatus(readEntry(await postForm('copilot_mcp', { op: 'revoke_token', id })))
}

export async function mcpSave(req: {
  enabled: boolean; port?: number; bind?: string
  /** Account display name. '' clears it; undefined leaves it unchanged. */
  searchAccount?: string
  /** Auth token. '' clears it; undefined leaves it unchanged. Never read back. */
  searchToken?: string
}): Promise<McpStatus> {
  const f: Record<string, string> = { op: 'save', enabled: req.enabled ? '1' : '0' }
  if (req.port) f.port = String(req.port)
  if (req.bind) f.bind = req.bind
  if (req.searchAccount !== undefined) f.search_account = req.searchAccount
  if (req.searchToken !== undefined) f.search_token = req.searchToken
  return toMcpStatus(readEntry(await postForm('copilot_mcp', f)))
}
