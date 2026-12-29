// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 告警调查（copilot_investigate）。事件报告 / 转飞书在 incident.ts（报告那棒的）。
 * 请求形状照 Elastic 版：{index, alert, window_minutes}。Splunk 的 handler 吃的是
 * 告警文本 + sourcetype，这里把文档序列化过去；index 在 Splunk 侧没有意义
 * （调查工具自己按实体查），只用来给报告标题。
 */
import { parseJson, postForm, readEntry, resultFields } from './core'
import { getLang } from '@/lib/i18n'

export interface InvestigateRequest {
  index: string
  alert: Record<string, unknown>
  window_minutes?: number
  masking_mode?: string
  /** A chat result row: its turn's SPL (null = unknown). See resultFields. */
  resultSpl?: string | null
}

export interface EvidenceCheck {
  version: number
  checked: number
  unverified: number
  items: { section: EvidenceSection; index: number; values: string[] }[]
}

export type EvidenceSection =
  | 'timeline'
  | 'affected_assets'
  | 'attack_chain'
  | 'mitre_techniques'
  | 'recommended_actions'
  | 'summary'
  | 'false_positive_reason'

export interface InvestigateResponse {
  summary: string
  alert_type: string
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical'
  is_likely_false_positive: boolean
  false_positive_reason: string
  timeline: { time: string; event: string }[]
  attack_chain: { phase: string; evidence: string }[]
  mitre_techniques: { id: string; name: string; evidence: string }[]
  affected_assets: { type: string; id: string }[]
  recommended_actions: string[]
  confidence: 'low' | 'medium' | 'high'
  context_count: number
  rag_chunks_used?: number
  /** Earlier investigations of the same entity the model was shown. */
  past_cases_used?: number
  /** Archive id of this conclusion ('' / absent when archiving failed). */
  analysis_id?: string
  /** Set on the answer to a follow-up question. */
  followup_question?: string
  degraded?: boolean
  /* set with degraded when the agentic turn failed and the simplified (requests)
     analysis answered: how many of the agent's searches it reused. */
  fallback_searches?: number
  agentic?: boolean
  agentic_steps?: number
  /* args = the SPL itself for run_spl, else JSON of the call args. run_spl fetches
     at most 20 rows, so `truncated` means hit_count is a floor (≥20). */
  tool_trace?: {
    tool: string
    args: string
    hit_count: number
    error?: string | null
    step?: number
    duration_ms?: number
    refused?: boolean
    truncated?: boolean
  }[]
  /** Post-hoc evidence check (copilot_evidence_check): items whose entities /
   *  timestamps don't appear in the alert, context or retrieved rows. Absent on
   *  records from before 2.0.17. */
  evidence_check?: EvidenceCheck
  /** recommended_actions index → its SPL that splunkd's parser rejected
   *  (copilot_splcheck). Absent when all parse and on older records. */
  spl_check?: Record<string, { spl: string; kind?: string; error?: string; index?: string }[]>
  /** cloud / private masking: [placeholder shape, real value] for the values the
   *  backend restored into this conclusion. Not shown; it must travel with the
   *  conclusion to reportIncident so the exec-summary prompt can mask them again. */
  mask_hints?: [string, string][]
}

function sourcetypeOf(doc: Record<string, unknown>): string | undefined {
  const st = doc.sourcetype ?? doc._sourcetype ?? (doc.raw as Record<string, unknown> | undefined)?.sourcetype
  return typeof st === 'string' && st ? st : undefined
}

export async function investigate(req: InvestigateRequest): Promise<InvestigateResponse> {
  const fields: Record<string, string> = {
    name: 'investigate',
    alert: JSON.stringify(req.alert),
    lang: getLang(),
    ...resultFields(req.resultSpl),
  }
  const st = sourcetypeOf(req.alert)
  if (st) fields.sourcetype = st
  if (req.masking_mode) fields.masking_mode = req.masking_mode
  return readConclusion(readEntry(await postForm('copilot_investigate', fields)))
}

/** 对已有结论追问：回来的是合并了新证据的完整结论，summary 第一句直接回答问题。 */
export async function investigateFollowup(prior: InvestigateResponse, question: string): Promise<InvestigateResponse> {
  const { analysis_id, ...conclusion } = prior
  return readConclusion(readEntry(await postForm('copilot_investigate', {
    name: 'investigate',
    op: 'followup',
    question,
    lang: getLang(),
    // The archived record brings its alert along; without one, post the conclusion back.
    ...(analysis_id ? { analysis_id } : { investigation: JSON.stringify(conclusion) }),
  })))
}

function readConclusion(c: ReturnType<typeof readEntry>): InvestigateResponse {
  const r = parseJson<Partial<InvestigateResponse>>(c.analysis)
  if (!r) throw new Error('AI 返回的调查结论不是合法 JSON')
  return {
    summary: '',
    alert_type: '',
    severity: 'info',
    is_likely_false_positive: false,
    false_positive_reason: '',
    timeline: [],
    attack_chain: [],
    mitre_techniques: [],
    affected_assets: [],
    recommended_actions: [],
    confidence: 'low',
    context_count: 0,
    ...r,
    ...(c.analysis_id ? { analysis_id: String(c.analysis_id) } : {}),
  } as InvestigateResponse
}

/** 推送结论到对外通道（copilot_notify 的告警卡）。 */
export async function investigateNotify(
  investigation: Record<string, unknown>,
  markdown?: string,
): Promise<{ dispatched: number }> {
  const fields: Record<string, string> = {
    name: 'investigate',
    op: 'notify',
    investigation: JSON.stringify(investigation),
    lang: getLang(),
  }
  if (markdown) fields.markdown = markdown
  const c = readEntry(await postForm('copilot_investigate', fields))
  return { dispatched: Number(c.dispatched ?? 0) }
}
