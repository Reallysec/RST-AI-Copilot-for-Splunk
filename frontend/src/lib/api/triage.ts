// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 批量分诊（copilot_triage）。Elastic 版是 `/api/triage/batch` + `/api/triage/escalate`；
 * 簇的字段名后端已按 Elastic 版出（rule_id / subject_field / subject_value / alert_ids…）。
 *
 * Splunk 语义：「从索引拉」= index + SPL 过滤片段 + 时间窗，不是 ES 的 JSON query。
 */
import { getJson, parseJson, postForm, readEntry, resultFields } from './core'
import { getLang } from '@/lib/i18n'

export interface TriageCluster {
  cluster_id: string
  rule_id: string
  subject_field: string
  subject_value: string
  count: number
  alert_ids: string[]
  first_seen: string | null
  last_seen: string | null
  severity: string
  /** null when unrated (rated === false). */
  priority_rank: number | null
  recommendation: string
  is_likely_fp: boolean
  fp_reason: string
  attack_intent: string | null
  /** false = the model returned no rating; severity / rank are placeholders. */
  rated?: boolean
  /** ≤3 条裁剪样本（本地看自己的数据，不脱敏）。 */
  samples?: Record<string, unknown>[]
  /** Advice SPL splunkd's parser rejected (copilot_splcheck); absent when all parse. */
  spl_check?: { spl: string; kind?: string; error?: string; index?: string }[]
}

export interface TriageBatchResponse {
  /** This run's id (its archive record id when archived): dispositions are kept per run. */
  run_id?: string
  total_alerts: number
  sampled_alerts?: number
  total_clusters: number
  scored_clusters: number
  truncated: boolean
  degraded?: boolean
  degraded_reason?: string
  rag_chunks_used?: number
  clusters: TriageCluster[]
  skipped_clusters?: Array<{ cluster_id: string; count: number; reason: string }>
}

/*
 * 交接来的告警可能是首页的 ES 形状 `{_id, _source}`（ResultTable 的适配层保留了
 * 这个信封，id 才不会丢），也可能是告警页的平铺文档。后端聚类看平铺字段，这里
 * 展平：`_id` 留着给 alert_ids 用。
 */
export function flattenAlert(a: Record<string, unknown>): Record<string, unknown> {
  const src = a._source
  if (src && typeof src === 'object' && !Array.isArray(src)) {
    return { _id: a._id, ...(src as Record<string, unknown>) }
  }
  return a
}

export async function triageBatch(req: {
  alerts?: Record<string, unknown>[]
  index?: string
  query?: string
  window_minutes?: number
  max_alerts?: number
  max_clusters_to_llm?: number
  /** Alerts handed over from a chat result: their turn's SPL (null = unknown). */
  resultSpl?: string | null
}): Promise<TriageBatchResponse> {
  const fields: Record<string, string> = { name: 'triage', lang: getLang(), ...resultFields(req.resultSpl) }
  if (req.alerts && req.alerts.length > 0) fields.alerts = JSON.stringify(req.alerts.map(flattenAlert))
  if (req.index) fields.index = req.index
  if (req.query) fields.query = req.query
  if (req.window_minutes) fields.window_minutes = String(req.window_minutes)
  if (req.max_alerts) fields.max_alerts = String(req.max_alerts)
  if (req.max_clusters_to_llm) fields.max_clusters_to_llm = String(req.max_clusters_to_llm)
  const c = readEntry(await postForm('copilot_triage', fields))
  return {
    ...(c.run_id ? { run_id: String(c.run_id) } : {}),
    total_alerts: Number(c.total_alerts ?? 0),
    sampled_alerts: Number(c.sampled_alerts ?? 0),
    total_clusters: Number(c.total_clusters ?? 0),
    scored_clusters: Number(c.scored_clusters ?? 0),
    truncated: String(c.truncated) === 'true',
    clusters: parseJson<TriageCluster[]>(c.clusters) ?? [],
    skipped_clusters: parseJson<TriageBatchResponse['skipped_clusters']>(c.skipped_clusters) ?? [],
  }
}

/** 升级一个簇到对外通道。`dispatched` = 触达的通道数（0 = 没配 / 阈值不够）。 */
export async function triageEscalate(cluster: Record<string, unknown>): Promise<{ dispatched: number }> {
  const c = readEntry(await postForm('copilot_triage', {
    name: 'triage', op: 'escalate', cluster: JSON.stringify(cluster),
  }))
  return { dispatched: Number(c.dispatched ?? 0) }
}

/*
 * 自动分诊（alert action 跑的那种）的一次 run，转成分诊页能直接摆的结果。
 * run 以 `ts` 为 id；那边的簇只有 signature / entity（没有 Elastic 版别名和 alert_ids），
 * 这里补齐。ponytail: 没有单条 get，列 100 条再挑；run 数一天几次，够用。
 */
export async function autoTriageRun(ts: string): Promise<{ search_name: string; ts_iso: string; result: TriageBatchResponse } | null> {
  const c = readEntry(await postForm('copilot_triage_results', { name: 'triage', limit: '100' }))
  const runs = parseJson<Array<{ ts: number; search_name: string; total_alerts: number; total_clusters: number; clusters: Array<Record<string, unknown>> }>>(c.runs) ?? []
  const run = runs.find((r) => String(r.ts) === ts || String(Math.floor(r.ts)) === ts)
  if (!run) return null
  const clusters: TriageCluster[] = run.clusters.map((k) => ({
    cluster_id: String(k.cluster_id ?? ''),
    rule_id: String(k.rule_id ?? k.signature ?? ''),
    subject_field: String(k.subject_field ?? k.entity_field ?? ''),
    subject_value: String(k.subject_value ?? k.entity ?? ''),
    count: Number(k.count ?? 0),
    alert_ids: Array.isArray(k.alert_ids) ? (k.alert_ids as string[]) : [],
    first_seen: typeof k.first_seen === 'string' ? k.first_seen : null,
    last_seen: typeof k.last_seen === 'string' ? k.last_seen : null,
    severity: String(k.severity ?? 'info'),
    priority_rank: k.rated === false || k.priority_rank == null ? null : Number(k.priority_rank),
    recommendation: String(k.recommendation ?? ''),
    is_likely_fp: Boolean(k.is_likely_fp),
    fp_reason: String(k.fp_reason ?? ''),
    attack_intent: k.rated === false ? null : String(k.attack_intent ?? ''),
    rated: k.rated !== false,
    samples: Array.isArray(k.samples) ? (k.samples as Record<string, unknown>[]) : [],
  }))
  return {
    search_name: run.search_name,
    ts_iso: new Date(run.ts * 1000).toISOString(),
    result: {
      total_alerts: run.total_alerts, total_clusters: run.total_clusters,
      scored_clusters: clusters.filter((k) => k.rated !== false).length, truncated: run.total_clusters > clusters.length, clusters,
    },
  }
}

/*
 * 告警降噪（P1）。统计是三处处置折叠（notable status / 自动分诊 ack·dismiss /
 * 分诊页 fp·handled），建议由模型出、减少量由后端跑真数据算。
 */
export interface NoiseSubject { field: string; value: string; count: number; fp: number; fp_share: number }
export interface NoiseRule {
  rule_name: string
  total: number
  fp: number
  tp: number
  open: number
  judged: number
  fp_rate: number
  model_fp: number
  noisy: boolean
  top_subjects: NoiseSubject[]
  first_seen: string | null
  last_seen: string | null
}
export interface NoiseStats {
  days: number
  index: string
  thresholds: { fp_rate_threshold: number; min_alerts: number; days: number }
  sources: Record<string, 'ok' | 'error'>
  rules: NoiseRule[]
}
export interface NoiseEstimate { ok: boolean; reason: string; before: number | null; after: number | null; reduction: number | null }
export interface NoiseSuggestion {
  kind: 'threshold' | 'suppress' | 'exclude'
  rationale: string
  risk: string
  spl?: string
  fields?: string[]
  period?: string
  estimate: NoiseEstimate
}
export interface NoiseSuggestResult { spl: string; applicable: boolean; app: string; suggestions: NoiseSuggestion[] }

export async function noiseStats(): Promise<NoiseStats> {
  const c = readEntry(await getJson('copilot_triage_results', { op: 'noise_stats' }))
  return parseJson<NoiseStats>(c.stats) ?? { days: 30, index: '', thresholds: { fp_rate_threshold: 0.6, min_alerts: 10, days: 30 }, sources: {}, rules: [] }
}

export async function noiseSuggest(rule: NoiseRule): Promise<NoiseSuggestResult> {
  const c = readEntry(await postForm('copilot_triage_results', {
    name: 'triage', op: 'suggest', rule_name: rule.rule_name, rule_stats: JSON.stringify(rule), lang: getLang(),
  }))
  return parseJson<NoiseSuggestResult>(c.result) ?? { spl: '', applicable: false, app: '', suggestions: [] }
}
