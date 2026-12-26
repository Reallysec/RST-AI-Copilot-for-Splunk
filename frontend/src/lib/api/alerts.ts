// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 实时告警 / 安全态势的数据层 —— copilot_alerts handler（读 index=notable）。
 * 类型名和字段沿用 Elastic 版 `api.ts`，页面代码照搬不改。
 *
 * Elastic 版的 SSE 流（/api/alerts/stream）在这里不存在：admin_external 不能流式，
 * 页面改成定时轮询 alertsList（见 pages/RealtimeAlertsPage.tsx 的 useAlertFeed）。
 */
import { asBool, asNum, getJson, parseJson, postForm, readEntry, searchAppUrl } from './core'

export interface RealtimeAlert {
  alert_id: string
  rule_id: string
  rule_name: string
  severity: string
  '@timestamp': string
  subject_field?: string | null
  subject_value?: string | null
  origin: string
  summary?: string
  summary_skipped?: boolean
  source_index?: string
  source_id?: string
  ingested_at?: string
  /** ES notable 自带的处置状态 / 责任人（Elastic 版没有）。 */
  status?: string | null
  owner?: string | null
  /** ES 当前的审阅状态（Incident Review 同款宏现算；没装 ES 时没有）。 */
  status_label?: string | null
  status_end?: boolean
  disposition_label?: string | null
}

export interface AlertDetail extends RealtimeAlert {
  raw?: Record<string, unknown>
}

/** Elastic 版的 AlertKibanaLink 在这里是「在 Splunk Search 中打开」—— 纯前端拼 URL。 */
export interface AlertSearchLink {
  search_url: string
  source_index: string
  source_id: string
}

export interface AlertIngestStatus {
  index: string
  interval: number
  enabled: boolean
  whitelisted: boolean
  /** Splunk 版：= 至少一条检测规则挂了本 App 的 alert action。 */
  webhook_enabled: boolean
  /** 装了 Enterprise Security（或配置了 notable_update 的替身）→ 调查/分诊里露「写回 ES」。 */
  es_installed: boolean
  /** `[alerts] notable_update_url` 指向测试替身（没有真 ES）：任何 id 格式都可以写回。 */
  notable_stub: boolean
  alert_action_rules?: number
  cursor_ts: string | null
  count_24h?: number
  summary_skipped_recent?: number
  summary_budget_s?: number
  summary_concurrency?: number
}

export interface AssetContext {
  business_name?: string | null
  criticality?: string | null
  category?: string | null
  owner?: string | null
  department?: string | null
  source: string
  confidence: string
  candidates: number
}

export interface AlertStats {
  total: number
  by_severity: Array<{ key: string; count: number }>
  by_rule: Array<{ key: string; count: number }>
  by_subject: Array<{ key: string; count: number }>
  over_time: Array<{ ts: string; count: number }>
}

function clean(params: Record<string, string | number | undefined>): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') out[k] = String(v)
  return out
}

export async function alertsList(params: {
  limit?: number
  severity?: string
  rule?: string
  since?: string
  until?: string
  before?: string
} = {}): Promise<{ alerts: RealtimeAlert[] }> {
  const c = readEntry(await getJson('copilot_alerts', clean({ op: 'list', ...params })))
  return { alerts: parseJson<RealtimeAlert[]>(c.alerts) ?? [] }
}

export async function alertDetail(id: string): Promise<AlertDetail> {
  const c = readEntry(await getJson('copilot_alerts', { op: 'get', id }))
  const a = parseJson<AlertDetail>(c.alert)
  if (!a) throw new Error('alert_not_found')
  return a
}

export async function alertsStats(params: { rule?: string; since?: string; until?: string } = {}): Promise<AlertStats> {
  const c = readEntry(await getJson('copilot_alerts', clean({ op: 'stats', ...params })))
  return {
    total: asNum(c.total),
    by_severity: parseJson<AlertStats['by_severity']>(c.by_severity) ?? [],
    by_rule: parseJson<AlertStats['by_rule']>(c.by_rule) ?? [],
    by_subject: parseJson<AlertStats['by_subject']>(c.by_subject) ?? [],
    over_time: parseJson<AlertStats['over_time']>(c.over_time) ?? [],
  }
}

export async function alertEnrichment(id: string): Promise<{ enrichment: AssetContext | null }> {
  const c = readEntry(await getJson('copilot_alerts', { op: 'enrichment', id }))
  return { enrichment: parseJson<AssetContext>(c.enrichment) }
}

export async function alertIngestStatus(): Promise<AlertIngestStatus> {
  const c = readEntry(await getJson('copilot_alerts', { op: 'ingest_status' }))
  return {
    index: String(c.index ?? ''),
    interval: asNum(c.interval),
    enabled: asBool(c.enabled),
    whitelisted: asBool(c.whitelisted),
    webhook_enabled: asBool(c.webhook_enabled),
    es_installed: asBool(c.es_installed),
    notable_stub: asBool(c.notable_stub),
    alert_action_rules: asNum(c.alert_action_rules),
    cursor_ts: c.cursor_ts ? String(c.cursor_ts) : null,
    count_24h: asNum(c.count_24h),
  }
}

/** ES notable 的处置状态（Incident Review 的五档；名字在这边，数字 id 后端换）。 */
export type NotableStatus = 'new' | 'in_progress' | 'pending' | 'resolved' | 'closed'

/** ES 自己的审阅状态（含客户自定义的），写回对话框的选项。id 是数字串。 */
export interface ReviewStatus {
  id: string
  label: string
  end: boolean
}
/** 拿不到 ES 列表时的五个默认值（和后端 DEFAULT_REVIEW_STATUSES 一致）。 */
export const DEFAULT_REVIEW_STATUSES: ReviewStatus[] = [
  { id: '1', label: 'New', end: false }, { id: '2', label: 'In Progress', end: false },
  { id: '3', label: 'Pending', end: false }, { id: '4', label: 'Resolved', end: true },
  { id: '5', label: 'Closed', end: true },
]

export async function notableStatuses(): Promise<ReviewStatus[]> {
  const c = readEntry(await getJson('copilot_alerts', { op: 'notable_statuses' }))
  const s = parseJson<ReviewStatus[]>(c.statuses)
  return s && s.length ? s : DEFAULT_REVIEW_STATUSES
}
export type NotableUrgency = 'informational' | 'low' | 'medium' | 'high' | 'critical'

/** Copilot 四档处置 → ES 状态。fp 关闭并说明；升级 = 有人在跟；open 回 New。
 *  只有 fp 带 ES 8 disposition（reviewstatuses.conf [disposition:3] = False Positive -
 *  Incorrect Analytic Logic）——其余三档对应哪个 disposition 说不准，不替分析员定。 */
export function dispoToNotable(s: 'open' | 'handled' | 'fp' | 'escalated'): { status: NotableStatus; comment?: string; disposition?: string } {
  switch (s) {
    case 'handled': return { status: 'resolved' }
    case 'fp': return { status: 'closed', comment: 'False positive (Copilot triage)', disposition: 'disposition:3' }
    case 'escalated': return { status: 'in_progress' }
    default: return { status: 'new' }
  }
}

/** 把 Copilot 的结论写回 ES notable（分析员）。ES 不在 → `es_not_installed`。 */
export async function notableUpdate(p: {
  event_ids: string[]
  /** 名字（NotableStatus）或 ES 状态的数字 id（含自定义状态）。 */
  status?: string
  urgency?: NotableUrgency
  comment?: string
  owner?: string
  disposition?: string
  /** 只写 ES 里还不是这个状态的 notable（后端先读当前状态），重复写回不再追加同一条备注。 */
  skip_unchanged?: boolean
  /** ES 里已结束（已解决 / 已关闭）的 notable 要改成未结束的状态：分析员确认过才带。 */
  allow_reopen?: boolean
  /** 从分析记录重新打开的分诊写回：只进审计行，追得到是哪条归档。 */
  origin?: 'archive'
  analysis_id?: string
}): Promise<{ ok: boolean; count: number; unchanged: number; invalid: number; reopen_ids: string[] }> {
  const c = readEntry(await postForm('copilot_alerts', {
    name: 'notable', op: 'notable_update', event_ids: JSON.stringify(p.event_ids),
    ...(p.status ? { status: p.status } : {}), ...(p.urgency ? { urgency: p.urgency } : {}),
    ...(p.comment ? { comment: p.comment } : {}), ...(p.owner ? { owner: p.owner } : {}),
    ...(p.disposition ? { disposition: p.disposition } : {}),
    ...(p.skip_unchanged ? { skip_unchanged: '1' } : {}),
    ...(p.allow_reopen ? { allow_reopen: '1' } : {}),
    ...(p.origin ? { origin: p.origin } : {}), ...(p.analysis_id ? { analysis_id: p.analysis_id } : {}),
  }))
  return {
    ok: asBool(c.ok), count: asNum(c.count), unchanged: asNum(c.unchanged), invalid: asNum(c.invalid),
    // ES has these in an end state and the target would reopen them: held back, not written.
    reopen_ids: parseJson<string[]>(c.reopen_ids) ?? [],
  }
}

/** ES 里这条 notable 现在的状态（Incident Review 的口径）。 */
export interface NotableState {
  event_id: string
  status: string
  status_label: string
  status_end: boolean
  disposition: string
  disposition_label: string
}

/** 重新打开的分诊：写回前先看 ES 现在是什么状态。没装 ES（或替身）→ 空。
 *  每次请求最多 100 条，最多 4 个请求并发；单个批次失败只少那一批的状态。 */
export async function notableStates(ids: string[]): Promise<NotableState[]> {
  const batches: string[][] = []
  for (let i = 0; i < ids.length; i += 100) batches.push(ids.slice(i, i + 100))
  const out: NotableState[] = []
  let es = true
  let next = 0
  async function worker() {
    while (es && next < batches.length) {
      const batch = batches[next++]
      try {
        const c = readEntry(await getJson('copilot_alerts', { op: 'notable_states', event_ids: JSON.stringify(batch) }))
        if (!asBool(c.es)) { es = false; return }
        out.push(...(parseJson<NotableState[]>(c.states) ?? []))
      } catch { /* that batch shows no state */ }
    }
  }
  await Promise.all(Array.from({ length: Math.min(4, batches.length) }, worker))
  return es ? out : []
}

/** 把告警源 index 写进 copilot.conf [alerts]（管理员）。 */
export async function alertsSaveIndex(index: string): Promise<{ index: string }> {
  const c = readEntry(await postForm('copilot_alerts', { name: 'alerts', op: 'save', index }))
  return { index: String(c.index ?? '') }
}

/** 「在 Splunk Search 中打开」这一条告警：按 id 反查 notable。 */
export function alertSearchLink(a: RealtimeAlert): AlertSearchLink {
  const idx = a.source_index || 'notable'
  const id = a.alert_id
  // ES 8 ids are computed at search time (SA-Utils get_event_id_meval), never stored.
  const t = /@@time(\d+)$/.exec(id)
  const spl = id.includes('@@')
    ? `index=${idx} ${t ? `earliest=${Number(t[1]) - 1} latest=${Number(t[1]) + 2}` : 'earliest=-90d'} | eval alert_id=coalesce(event_id, source_event_id, replace(_bkt, ".*~(.+)", "\\1")."@@".index."@@".md5(_time._raw)) | where alert_id="${id.replace(/"/g, '\\"')}"`
    : id.includes('@')
    ? `index=${idx} earliest=${Math.floor(Number(id.split('@')[1]) - 1)} latest=${Math.floor(Number(id.split('@')[1]) + 2)} | where _cd="${id.split('@')[0]}"`
    : `index=${idx} earliest=-90d event_id="${id.replace(/"/g, '\\"')}"`
  return { search_url: searchAppUrl(spl), source_index: idx, source_id: a.source_id ?? '' }
}

// ---- 自动分诊（原 AutoTriagePage，并入实时告警页顶部）----

export interface AutoTriageRun {
  ts: number
  search_name: string
  owner: string
  total_alerts: number
  total_clusters: number
  engine: string
  clusters: unknown[]
}

export async function autoTriageRuns(limit = 20): Promise<AutoTriageRun[]> {
  const c = readEntry(await postForm('copilot_triage_results', { name: 'triage', limit: String(limit) }))
  return parseJson<AutoTriageRun[]>(c.runs) ?? []
}

export async function autoTriageRunNow(ruleName: string): Promise<AutoTriageRun[]> {
  const c = readEntry(await postForm('copilot_triage_results', { name: 'triage', op: 'run_now', rule_name: ruleName }))
  return parseJson<AutoTriageRun[]>(c.runs) ?? []
}
