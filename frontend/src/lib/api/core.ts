// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Splunk admin_external REST client —— 所有 `lib/api/<page>.ts` 共用的底座。
 *
 * Splunk Web 的同源代理自动带 session cookie；非 GET 请求要附 CSRF form-key
 * （cookie `splunkweb_csrf_token_<port>`）。URL 前缀按页面 locale 推导，同一个
 * bundle 在 /en-US、/zh-CN 下都能跑。
 *
 * 错误：handler 用 `{messages:[{type,text}]}` 报错。text 若是 JSON
 * `{detail, code, params}`（Elastic 版 api_errors.py 的形状），英文界面按 code 取
 * `locales/errors.ts` 的英文模板；否则原文照显。再按消息内容归类成 category
 * （license / auth / rate_limit …）供页面决定要不要给「重试」按钮。
 */
import { translate } from '@/lib/i18n'
import { apiErrorMessage } from '@/locales/errors'
import { libCopy, type LibKey } from '@/locales/lib'

export const APP_NAME = 'rst_splunk_ai_copilot'

export function getLocale(): string {
  const m = window.location.pathname.match(/^\/([a-zA-Z-]{2,5})\//)
  return (m && m[1]) || 'en-US'
}

function getFormKey(): string {
  const port = window.location.port || (window.location.protocol === 'https:' ? '443' : '80')
  const re = new RegExp('splunkweb_csrf_token_' + port + '=([^;]+)')
  let match = document.cookie.match(re)
  if (!match) match = document.cookie.match(/splunkweb_csrf_token_\d+=([^;]+)/)
  return match ? decodeURIComponent(match[1]) : ''
}

/** admin_external handler 的 URL：`servicesNS/nobody/<app>/admin/<handler>`。 */
export function adminUrl(handler: string, params?: Record<string, string>): string {
  const qs = new URLSearchParams({ output_mode: 'json', ...(params ?? {}) })
  return `/${getLocale()}/splunkd/__raw/servicesNS/nobody/${APP_NAME}/admin/${handler}?${qs.toString()}`
}

/** splunkd 原生端点（authentication/current-context、server/info …）。 */
export function splunkdUrl(path: string, params?: Record<string, string>): string {
  const qs = new URLSearchParams({ output_mode: 'json', ...(params ?? {}) })
  return `/${getLocale()}/splunkd/__raw/${path.replace(/^\//, '')}?${qs.toString()}`
}

/** 「在 Splunk Search 中打开」—— Elastic 版的 Kibana 链接在这里的等价物。 */
export function searchAppUrl(spl: string): string {
  return `/${getLocale()}/app/search/search?q=${encodeURIComponent(spl)}`
}

// ---- 错误 ----

export type ErrorCategory =
  | 'auth'
  | 'rate_limit'
  | 'server'
  | 'timeout'
  | 'transport'
  | 'circuit_open'
  | 'bad_response'
  | 'truncated'
  | 'config'
  | 'license'
  | 'client'
  | 'unknown'

export interface ApiError extends Error {
  status: number
  body?: unknown
  /** 后端错误码（有则给），前端只按它查英文表。 */
  code?: string
  category: ErrorCategory
  retryable: boolean
  /** 一句给分析员看的提示（当前界面语言）。 */
  friendly: string
  /** 整个产品被许可锁住 —— AppShell 挂横幅，页面不再各自解释。 */
  licenseBlocked?: boolean
  /** 付费功能不在当前版本里 —— AppShell 弹升级框，页面不必再报一遍。 */
  upgradeNeeded?: boolean
}

/*
 * License hard-fail surfacing。handler 对每个受许可闸的动作在未激活 / 过期 /
 * 吊销时报错，AppShell 收到这个事件后在内容区渲染一条横幅。
 */
export const LICENSE_BLOCKED_EVENT = 'rst:license-blocked'

/*
 * 付费功能不在当前版本里（feature_sealed）。广播出去，由 AppShell 的 <UpgradeHost/>
 * 弹升级框 —— 页面自己在点之前就按 useEntitlements 拦，这里是兜底：漏拦的按钮、
 * 许可在会话中途过期。Splunk 的 admin 框架一律回 500，所以按 code 认，不看状态码。
 */
export const UPGRADE_NEEDED_EVENT = 'rst:upgrade-needed'

export interface UpgradeNeededDetail {
  code?: string
  /** 后端 params.feature_id（有的话）：弹框据此说出是哪项企业版功能。 */
  feature?: string
  /** 后端给的整句说明 —— 没有 feature_id 的老 handler 用它。 */
  message?: string
}

/** Returns true when this error is a paid-feature refusal (and broadcasts it). */
export function emitUpgradeNeeded(code: string, params: Record<string, unknown> | undefined, message?: string): boolean {
  if (code !== 'feature_sealed') return false
  const feature = typeof params?.feature_id === 'string' ? params.feature_id : undefined
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent<UpgradeNeededDetail>(UPGRADE_NEEDED_EVENT, { detail: { code, feature, message } }))
  }
  return true
}

export interface LicenseBlockedDetail {
  status: string
  detail: string
}

const LICENSE_HARD_FAIL: Record<string, string> = {
  license_required: 'required',
  license_invalid: 'invalid',
  license_revoked: 'revoked',
  license_expired: 'expired',
  license_host_mismatch: 'host_mismatch',
  license_offline_grace_expired: 'heartbeat_lost',
  license_node_limit_reached: 'heartbeat_lost',
  license_check_failed: 'invalid',
  license_unavailable: 'required',
}

function licenseStatusOf(code: string, message: string): string | null {
  if (code && LICENSE_HARD_FAIL[code]) return LICENSE_HARD_FAIL[code]
  const m = message.toLowerCase()
  for (const k of Object.keys(LICENSE_HARD_FAIL)) if (m.includes(k)) return LICENSE_HARD_FAIL[k]
  return null
}

function classify(status: number, message: string, code: string): { category: ErrorCategory; retryable: boolean; friendly: string } {
  const m = (message || '').toLowerCase()
  const has = (...needles: string[]) => needles.some((n) => m.includes(n) || code === n)
  const f = (k: LibKey) => translate(libCopy, k)

  if (has('熔断', 'circuit')) return { category: 'circuit_open', retryable: true, friendly: f('friendlyCircuit') }
  // 许可要先于 auth 分支：受闸 handler 的 license_required 文案里也有 "not"/"key" 之类的字。
  if (licenseStatusOf(code, m)) return { category: 'license', retryable: false, friendly: f('friendlyLicense') }
  if (has('http 401', 'http 403', 'api_key', 'api key', 'unauthorized', 'not configured'))
    return { category: 'auth', retryable: false, friendly: f('friendlyAuth') }
  if (has('http 429', 'rate limit', 'rate_limited', 'too many requests', '请求过于频繁'))
    return { category: 'rate_limit', retryable: true, friendly: f('friendlyRateLimit') }
  if (has('timed out', 'timeout')) return { category: 'timeout', retryable: true, friendly: f('friendlyTimeout') }
  if (has('transport error', 'failed to fetch', 'network'))
    return { category: 'transport', retryable: true, friendly: f('friendlyTransport') }
  if (has('http 500', 'http 502', 'http 503', 'http 504'))
    return { category: 'server', retryable: true, friendly: f('friendlyServer') }
  // 推理模型把 max_tokens 吃光：重试没用，要调大上限或关推理。
  if (has('cannot be switched off')) return { category: 'truncated', retryable: false, friendly: f('friendlyTruncatedAlwaysThinks') }
  if (has('truncated')) return { category: 'truncated', retryable: false, friendly: f('friendlyTruncated') }
  if (has('not valid json', '不是合法 json', 'bad response', 'did not return valid json'))
    return { category: 'bad_response', retryable: true, friendly: f('friendlyBadResponse') }
  if (status >= 400 && status < 500)
    return { category: 'client', retryable: false, friendly: message || f('friendlyClient') }
  return { category: 'unknown', retryable: status >= 500, friendly: message || f('friendlyUnknown') }
}

export function isRetryable(err: unknown): boolean {
  return !!err && typeof err === 'object' && (err as ApiError).retryable === true
}

export function isApiError(err: unknown): err is ApiError {
  return !!err && typeof err === 'object' && 'status' in err && 'category' in err
}

/** splunkd 错误体 → {detail, code, params}。text 是 JSON 就解出来，否则 detail = text。 */
export function parseErrorBody(payload: unknown, fallback: string): { detail: string; code: string; params?: Record<string, unknown> } {
  const msgs = (payload as { messages?: { text?: string }[] } | null)?.messages
  const text = Array.isArray(msgs) && msgs[0]?.text ? String(msgs[0].text) : ''
  // admin 框架会在 AdminManagerException 前面加 "<class '…'>: "，JSON 体在后面。
  const brace = text.indexOf('{')
  if (brace >= 0 && text.trimEnd().endsWith('}')) {
    try {
      const j = JSON.parse(text.slice(brace)) as { detail?: string; code?: string; params?: Record<string, unknown> }
      return { detail: j.detail ?? text, code: j.code ?? '', params: j.params }
    } catch {
      /* 不是 JSON */
    }
  }
  // 老写法 AdminManagerException("internal_error: …")：切成 code + reason。
  const legacy = /^(?:<class '[^']*'>:\s*)?([a-z_]+):\s*(.+)$/s.exec(text.trim())
  if (legacy) return { detail: legacy[2], code: legacy[1], params: { reason: legacy[2] } }
  return { detail: text || fallback, code: '' }
}

function makeApiError(status: number, payload: unknown): ApiError {
  const parsed = parseErrorBody(payload, `HTTP ${status}`)
  const detail = apiErrorMessage(parsed, parsed.detail)
  const ls = licenseStatusOf(parsed.code, parsed.detail)
  if (ls && typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent<LicenseBlockedDetail>(LICENSE_BLOCKED_EVENT, { detail: { status: ls, detail } }))
  }
  // License-blocked errors keep their text too: the banner says it once for the
  // shell, but the page that was clicked must not fall back to a generic line.
  const err = new Error(detail) as ApiError
  err.status = status
  err.body = payload
  err.code = parsed.code || undefined
  Object.assign(err, classify(status, parsed.detail, parsed.code))
  if (ls) err.licenseBlocked = true
  if (emitUpgradeNeeded(parsed.code, parsed.params, detail)) err.upgradeNeeded = true
  return err
}

function transportError(e: unknown): ApiError {
  const msg = `transport error: ${(e as Error)?.message || 'failed to fetch'}`
  const err = new Error(msg) as ApiError
  err.status = 0
  Object.assign(err, classify(0, msg, ''))
  return err
}

async function run(url: string, init: RequestInit, method: string): Promise<unknown> {
  let res: Response
  try {
    res = await fetch(url, {
      ...init,
      method,
      credentials: 'include',
      headers: {
        'X-Splunk-Form-Key': getFormKey(),
        'X-Requested-With': 'XMLHttpRequest',
        Accept: 'application/json',
        ...(init.headers ?? {}),
      },
    })
  } catch (e) {
    throw transportError(e)
  }
  const text = await res.text()
  let parsed: unknown
  try {
    parsed = text ? JSON.parse(text) : null
  } catch {
    parsed = { raw: text }
  }
  if (!res.ok) throw makeApiError(res.status, parsed)
  return parsed
}

/** GET handler（handleList），返回整个 splunkd 响应体。 */
export function getJson(handler: string, params?: Record<string, string>): Promise<unknown> {
  return run(adminUrl(handler, params), {}, 'GET')
}

/** POST handler（handleCreate / handleEdit）。admin_external 要求表单体，且必须带 `name`。 */
export function postForm(
  handler: string,
  fields: Record<string, string>,
  opts: { signal?: AbortSignal } = {},
): Promise<unknown> {
  const body = new URLSearchParams()
  // admin 框架没有 `name` 就拒收（"Cannot perform action POST without a target name"）；
  // 调用方漏了就补一个占位，值本身 handler 不看。
  if (!('name' in fields)) body.append('name', 'result')
  for (const [k, v] of Object.entries(fields)) body.append(k, v)
  return run(
    adminUrl(handler),
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: body.toString(), signal: opts.signal },
    'POST',
  )
}

/** splunkd 原生端点 GET（不是我们的 handler）。 */
export function getSplunkd(path: string, params?: Record<string, string>): Promise<unknown> {
  return run(splunkdUrl(path, params), {}, 'GET')
}

/** admin_external 响应的第一个 entry 的 content —— handler 的返回值都在这。 */
export function readEntry(resp: unknown): Record<string, unknown> {
  if (!resp || typeof resp !== 'object') return {}
  const r = resp as { entry?: { content?: Record<string, unknown> }[] }
  return r.entry?.[0]?.content ?? {}
}

/** handler 常把复杂值 JSON 串在一个字段里；这里解回来。 */
export function parseJson<T>(v: unknown): T | null {
  if (typeof v !== 'string' || !v) return null
  try {
    return JSON.parse(v) as T
  } catch {
    return null
  }
}

export function asBool(v: unknown): boolean {
  return v === true || String(v ?? '') === 'true' || String(v ?? '') === '1'
}

export function asNum(v: unknown, dflt = 0): number {
  const n = Number(v)
  return Number.isFinite(n) ? n : dflt
}

// 元数据（索引 / sourcetype / 字段）会话内基本不变 —— 客户端小 TTL 缓存，切范围即刻。
const _listCache = new Map<string, { ts: number; data: unknown }>()
const _LIST_TTL = 5 * 60 * 1000

export async function cachedList<T>(key: string, loader: () => Promise<T>): Promise<T> {
  const hit = _listCache.get(key)
  if (hit && Date.now() - hit.ts < _LIST_TTL) return hit.data as T
  const data = await loader()
  _listCache.set(key, { ts: Date.now(), data })
  return data
}

/** Marks the request as carrying a chat result row (shown in clear) and passes
 *  its turn's SPL, so the backend masks each column by the field it came from. */
export function resultFields(resultSpl: string | null | undefined): Record<string, string> {
  if (resultSpl === undefined) return {}
  return resultSpl ? { from_result: '1', result_spl: resultSpl } : { from_result: '1' }
}
