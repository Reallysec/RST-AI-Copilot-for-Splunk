// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 产品激活（copilot_lic handler）：产品激活页用 status / activate / deactivate /
 * host-fingerprint，形状照 Elastic 版的 LicensePage；侧栏锁标、锁定页、升级弹窗读
 * status 里的 edition / entitled（lib/entitlements）。
 */
import { asBool, asNum, getJson, parseJson, postForm, readEntry } from './core'
import { apiErrorMessage } from '@/locales/errors'

export type Edition = 'community' | 'trial' | 'enterprise'

/** 企业版功能 id —— 与 bin/copilot_gate.py 的 FEATURE_NAMES 一一对应（另加离线激活）。
    不在这里的功能都属于开源版。 */
export const PAID_FEATURES = [
  'agentic_investigation', 'incident_report', 'scheduled_reports',
  'es_incident_writeback', 'ticketing', 'mcp_server', 'audit_forwarding', 'llm_failover',
  'offline_issuance',
] as const
export type PaidFeature = (typeof PAID_FEATURES)[number]

export function isPaidFeature(v: string): v is PaidFeature {
  return (PAID_FEATURES as readonly string[]).includes(v)
}

// ---- 产品激活页（Elastic 版 /api/license/{status,activate,deactivate,host-fingerprint,server-guid}） ----

export type LicenseStatusCode =
  | 'unactivated' | 'valid' | 'expiring' | 'grace' | 'expired' | 'revoked' | 'invalid' | 'heartbeat_lost' | 'unknown'

export interface LicenseStatus {
  status: LicenseStatusCode
  license_id?: string | null
  license_type?: string | null
  /** Elastic 版这里是签发邮箱；Splunk 版许可载荷里是客户名，占同一格。 */
  email?: string | null
  expiry_date?: string | null
  features?: string[]
  activation_mode?: 'online' | 'offline' | null
  days_remaining?: number | null
  last_heartbeat_ok_at?: string | null
  server_guid?: string | null
  host_fingerprint?: string | null
  /** Raw SDK text: statusOf reads it, the page does not show it. */
  error?: string | null
  /** The failure reason in the UI language (known reason code translated, unknown raw). */
  error_text?: string | null
  /** 老 handler 不带这两个字段 —— useEntitlements 按「全放行」处理，交给后端兜底。 */
  edition?: Edition
  entitled?: Partial<Record<PaidFeature, boolean>>
  /** false = 不含企业版代码的开源构建，装不了许可；老 handler 不带这个字段，按可以激活处理。 */
  can_activate?: boolean
  /** 持有本应用角色的 Splunk 用户数；拿不到时 null。只提示，不拦。 */
  seats_used?: number | null
  /** 许可的席位数；null / -1 = 不限。 */
  max_users?: number | null
  seats_over?: boolean
  /** 搜索头集群里每个成员各自的离线证（rst_copilot_license_key.<guid>）。 */
  offline_slots?: OfflineSlot[]
  /** 许可服务器上次拒绝激活本机的原因是节点已满时，那份许可的节点上限；否则 null。 */
  node_limit?: number | null
  /** 许可授予、但本机没有密钥解不开的密封功能（entitlement id）。闸门照放行，引擎打不开。 */
  sealed_locked?: string[]
  /** 老载荷 features=None：后端报成 ['*']，但签名里其实没有字面的 '*'。 */
  features_legacy?: boolean
  /** 密封功能探测本身出错，sealed_locked 是兜底的「全部锁定」，不是真实原因。 */
  sealed_check_failed?: boolean
  /** 探测失败的已知原因（固定代码）；'no_fingerprint' = 本机读不到硬件指纹，刷新不会好。 */
  sealed_check_reason?: string
}

export interface OfflineSlot {
  server_guid: string
  license_id: string
  expiry_date: string
  this_host: boolean
}

/* handler 给的是 installed / valid / error / revoked / in_offline_grace / days_remaining
   几个旗子；页面要的是 Elastic 版那一个状态词。规则：没装 → unactivated；装了但校验不过
   → 按错误文案分 expired / revoked / invalid；校验过 → revoked > grace > expiring(最后 7 天) > valid。 */
/** "Expiring" = the last 7 days of the term, as in the Elastic sibling
 * (license_state.GRACE_PERIOD_DAYS): a 30-day license is not "expiring" the day
 * it is issued. days_remaining is whole days, floored (LicenseVerifier). */
export const EXPIRING_DAYS = 7

export function heartbeatStale(lastOk: unknown, now = Date.now()): boolean {
  if (!lastOk) return true
  const t = Date.parse(String(lastOk))
  return !Number.isFinite(t) || now - t > 24 * 3600 * 1000
}

export function statusOf(c: Record<string, unknown>): LicenseStatusCode {
  if (!asBool(c.installed)) return 'unactivated'
  if (!asBool(c.valid)) {
    const e = String(c.error ?? '').toLowerCase()
    if (e.includes('expired') || e.includes('过期')) return 'expired'
    if (e.includes('revoked') || e.includes('吊销')) return 'revoked'
    if (e.includes('heartbeat') || e.includes('grace')) return 'heartbeat_lost'
    return 'invalid'
  }
  if (asBool(c.revoked)) return 'revoked'
  // 离线（气隙）证不打卡：last_heartbeat_ok_at 永远为空，heartbeatStale 恒 true，
  // 不能拿心跳陈旧度画徽标。闸门对 offline 只校本机指纹、不看 in_offline_grace，
  // 所以这里直接落到 expiring/valid，别顶一个永久黄「宽限期」标。
  const offline = c.activation_mode === 'offline' || c.mode === 'offline'
  if (!offline) {
    // 在线证：闸门在 in_offline_grace=false 时整体上闸（license_offline_grace_expired），
    // 每个 AI 调用都被拒 —— 徽标必须反映「已断」，不能还是绿的。handler 只在自身
    // 异常时给空串（未知），空串不翻红，与闸门那层「异常不拦」保持一致。
    if (String(c.in_offline_grace) === 'false') return 'heartbeat_lost'
    // in_offline_grace=true 但心跳确实断了（>24h 或从没成功过）→ 还在宽限窗内的黄标。
    if (asBool(c.in_offline_grace) && heartbeatStale(c.last_heartbeat_ok_at)) return 'grace'
  }
  const days = c.days_remaining === '' || c.days_remaining == null ? null : asNum(c.days_remaining, NaN)
  if (days != null && Number.isFinite(days) && days < EXPIRING_DAYS) return 'expiring'
  return 'valid'
}

export async function licenseStatus(): Promise<LicenseStatus> {
  const c = readEntry(await getJson('copilot_lic'))
  const days = c.days_remaining === '' || c.days_remaining == null ? null : asNum(c.days_remaining, 0)
  return {
    status: statusOf(c),
    license_id: c.license_id ? String(c.license_id) : null,
    license_type: c.license_type ? String(c.license_type) : null,
    email: c.customer ? String(c.customer) : null,
    expiry_date: c.expiry_date ? String(c.expiry_date) : null,
    features: parseJson<string[]>(c.features) ?? [],
    activation_mode: c.activation_mode === 'offline' ? 'offline' : c.activation_mode === 'online' ? 'online' : null,
    days_remaining: days,
    last_heartbeat_ok_at: c.last_heartbeat_ok_at ? String(c.last_heartbeat_ok_at) : null,
    server_guid: c.server_guid ? String(c.server_guid) : null,
    host_fingerprint: c.host_fingerprint ? String(c.host_fingerprint) : null,
    error: c.error ? String(c.error) : null,
    error_text: c.error_detail
      ? apiErrorMessage({ detail: String(c.error_detail), code: String(c.error_code ?? '') })
      : null,
    edition: isEdition(c.edition) ? c.edition : undefined,
    entitled: parseJson<Partial<Record<PaidFeature, boolean>>>(c.entitled) ?? undefined,
    can_activate: String(c.can_activate) !== 'false',
    seats_used: c.seats_used === '' || c.seats_used == null ? null : asNum(c.seats_used, 0),
    max_users: c.max_users === '' || c.max_users == null ? null : asNum(c.max_users, -1),
    seats_over: asBool(c.seats_over),
    offline_slots: parseJson<OfflineSlot[]>(c.offline_slots) ?? [],
    node_limit: c.node_limit === '' || c.node_limit == null ? null : asNum(c.node_limit, 0),
    sealed_locked: parseJson<string[]>(c.sealed_locked) ?? [],
    features_legacy: asBool(c.features_legacy),
    sealed_check_failed: asBool(c.sealed_check_failed),
    sealed_check_reason: c.sealed_check_reason ? String(c.sealed_check_reason) : '',
  }
}

function isEdition(v: unknown): v is Edition {
  return v === 'community' || v === 'trial' || v === 'enterprise'
}

/** 指纹在 GET 里一起给（激活前就要能拿到）；单独一个函数是为了页面照 Elastic 版写。 */
export async function licenseHostFingerprint(): Promise<{ host_fingerprint: string | null; server_guid: string | null }> {
  const c = readEntry(await getJson('copilot_lic'))
  return {
    host_fingerprint: c.host_fingerprint ? String(c.host_fingerprint) : null,
    server_guid: c.server_guid ? String(c.server_guid) : null,
  }
}

export async function licenseActivate(licenseKey: string, acceptedTerms: string): Promise<{ ok: boolean; activation_mode?: string; activate_warning?: string }> {
  const c = readEntry(await postForm('copilot_lic', { op: 'activate', license_key: licenseKey, accepted_terms: acceptedTerms }))
  return {
    ok: asBool(c.ok),
    activation_mode: c.activation_mode ? String(c.activation_mode) : undefined,
    activate_warning: c.activate_warning ? String(c.activate_warning) : undefined,
  }
}

export async function licenseDeactivate(): Promise<{ ok: boolean }> {
  const c = readEntry(await postForm('copilot_lic', { op: 'deactivate' }))
  return { ok: asBool(c.ok) }
}

export async function licenseReload(): Promise<{ ok: boolean }> {
  const c = readEntry(await postForm('copilot_lic', { op: 'reload' }))
  return { ok: asBool(c.ok) }
}

// ---- 首页引导清单 + 演示数据（copilot_onboarding handler）。放在这个文件是因为
// 清单的核心一步就是许可 / 试用，且 settings.ts / index.ts 正被别的改动占着。 ----

export interface OnboardingStatus {
  /** null = 这一步的信号读不到（画成未知，不画绿）。 */
  llm_configured: boolean | null
  license: 'none' | 'valid' | 'invalid' | null
  whitelist_set: boolean | null
  demo_seeded: boolean | null
  asked: boolean | null
  demo: { index: string; exists: boolean; events: number; rules?: string[] }
}

function tri(v: unknown): boolean | null {
  if (v === '' || v == null) return null
  return asBool(v)
}

export async function onboardingStatus(): Promise<OnboardingStatus> {
  const c = readEntry(await getJson('copilot_onboarding'))
  const lic = String(c.license ?? '')
  return {
    llm_configured: tri(c.llm_configured),
    license: lic === 'none' || lic === 'valid' || lic === 'invalid' ? lic : null,
    whitelist_set: tri(c.whitelist_set),
    demo_seeded: tri(c.demo_seeded),
    asked: tri(c.asked),
    demo: parseJson<OnboardingStatus['demo']>(c.demo) ?? { index: '', exists: false, events: 0 },
  }
}

export async function seedDemoData(): Promise<{ ok: boolean; result: Record<string, unknown> }> {
  const c = readEntry(await postForm('copilot_onboarding', { op: 'seed_demo' }))
  return { ok: asBool(c.ok), result: parseJson<Record<string, unknown>>(c.result) ?? {} }
}

export async function removeDemoData(): Promise<{ ok: boolean; result: Record<string, unknown> }> {
  const c = readEntry(await postForm('copilot_onboarding', { op: 'remove_demo' }))
  return { ok: asBool(c.ok), result: parseJson<Record<string, unknown>>(c.result) ?? {} }
}
