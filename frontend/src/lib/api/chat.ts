// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 首页对话面的数据层 —— Elastic 版 `api.ts` 里 generate / execute / conversation* /
 * feedback / kibanaLink 那几条，换成本仓的 handler：
 *
 *   /api/generate          → copilot_nl2spl（只读 SPL + toolguard）
 *   /api/execute           → copilot_preview（`count` 是 `| head N` 的 N；时间
 *                            窗走搜索作业的 earliest_time / latest_time）
 *   /api/conversations/*   → copilot_conversations（KV store）
 *   /api/feedback          → copilot_feedback（audit 事件）
 *   /api/kibana-link       → 「在 Splunk Search 中打开」，纯前端拼 URL
 *
 * 查询在页面里是 Elastic 版的 `Record<string, unknown>`（DSL 对象），这里就是
 * `{ spl }` —— 见 lib/execSpl.ts。
 */
import {
  asBool,
  asNum,
  getJson,
  parseJson,
  postForm,
  readEntry,
  searchAppUrl,
  type ApiError,
} from './core'
import { detectKind, toExecuteResponse, type AppliedTimeWindow, type ExecuteResponse } from './execute'
import { baseSearch, joinPipeline, pipelineTail, splOf } from '@/lib/execSpl'
import { getLang } from '@/lib/i18n'
import type { TroubleshootReport } from './platform'

// ── generate ──────────────────────────────────────────────────────────────

export interface GenerateRequest {
  question: string
  /** 留空 = 让模型按问题自己挑 index。`*` = 全部日志。 */
  index?: string
  conversation_id?: string | null
  /** 轮询 copilot_progress 用的 id；调用方生成。 */
  request_id?: string
  signal?: AbortSignal
}

export interface GenerateResponse {
  spl: string
  explanation: string
  confidence: 'low' | 'medium' | 'high'
  confidence_reason: string
  refused: boolean
  prompt_version: string | null
  thread_id: string | null
  cached: boolean
  kb_references?: Array<{ title: string; score: number }>
  /** 解法库里参考过的已验证相似问题（copilot_solutions）。 */
  solutions_used?: SolutionUsed[]
  /** 追问里像纠错句时，后端提炼出的持久事实；确认后才进知识库。 */
  correction_proposal?: CorrectionProposal | null
  /** 纠错轮：这条 SPL 实际回答的是上一轮的问题，解法库按它记。 */
  correction_of?: string | null
  /** 问的是 Splunk 本身的故障：没有 SPL，直接带回排查结果。 */
  troubleshoot?: TroubleshootReport | null
}

export interface SolutionUsed {
  question: string
  score: number
}

export interface CorrectionProposal {
  title: string
  content: string
}

function confidenceOf(v: unknown): GenerateResponse['confidence'] {
  return v === 'low' || v === 'high' ? v : 'medium'
}

export async function generate(req: GenerateRequest): Promise<GenerateResponse> {
  const fields: Record<string, string> = { name: 'query', natural_language: req.question, lang: getLang() }
  if (req.index) fields.index_hint = req.index
  if (req.conversation_id) fields.thread_id = req.conversation_id
  if (req.request_id) fields.request_id = req.request_id
  const c = readEntry(await postForm('copilot_nl2spl', fields, { signal: req.signal }))
  const spl = String(c.spl ?? '')
  return {
    spl,
    explanation: String(c.explanation ?? ''),
    confidence: confidenceOf(c.confidence),
    confidence_reason: String(c.confidence_reason ?? ''),
    refused: asBool(c.refused) || (!spl && !c.troubleshoot),
    prompt_version: typeof c.prompt_version === 'string' ? c.prompt_version : null,
    thread_id: typeof c.thread_id === 'string' && c.thread_id ? c.thread_id : null,
    cached: asBool(c.cached),
    kb_references: parseJson<Array<{ title: string; score: number }>>(c.kb_references) ?? undefined,
    solutions_used: parseJson<SolutionUsed[]>(c.solutions_used) ?? undefined,
    correction_proposal: parseJson<CorrectionProposal>(c.correction_proposal) ?? null,
    correction_of: typeof c.correction_of === 'string' && c.correction_of ? c.correction_of : null,
    troubleshoot: parseJson<TroubleshootReport>(c.troubleshoot) ?? null,
  }
}

// ── solutions library + corrections（copilot_nl2spl 的 op=*） ─────────────

/** 预览有结果后调：把 (问题, index, SPL) 记进解法库。best-effort，调用方吞错。 */
export async function solutionRecord(req: {
  question: string
  index: string
  spl: string
  hits: number
  confidence?: string
}): Promise<{ recorded: boolean }> {
  const c = readEntry(
    await postForm('copilot_nl2spl', {
      name: 'solution',
      op: 'solution_record',
      question: req.question,
      index: req.index,
      spl: req.spl,
      hits: String(req.hits),
      confidence: req.confidence ?? '',
    }),
  )
  return { recorded: asBool(c.recorded) }
}

/** 点踩：这一问的解法不再作 few-shot。 */
export async function solutionDemote(req: { question: string; index: string }): Promise<{ updated: number }> {
  const c = readEntry(
    await postForm('copilot_nl2spl', {
      name: 'solution',
      op: 'solution_demote',
      question: req.question,
      index: req.index,
      reason: 'thumbs_down',
    }),
  )
  return { updated: asNum(c.updated) }
}

/** 用户点了「记住」：把提炼出的事实写进知识库（metadata.source=correction）。 */
export async function correctionConfirm(req: {
  title: string
  content: string
  question?: string
  index?: string
}): Promise<{ captured: boolean; doc_id: string | null }> {
  const c = readEntry(
    await postForm('copilot_nl2spl', {
      name: 'correction',
      op: 'correction_confirm',
      title: req.title,
      content: req.content,
      question: req.question ?? '',
      index: req.index ?? '',
    }),
  )
  return { captured: asBool(c.captured), doc_id: c.doc_id ? String(c.doc_id) : null }
}

// ── progress（生成中的阶段，copilot_progress 轮询）────────────────────────

export interface ProgressEvent {
  t: number
  phase: string
  detail?: string
  done?: boolean
}

export async function getProgress(requestId: string): Promise<{ events: ProgressEvent[]; done: boolean }> {
  const c = readEntry(await getJson('copilot_progress', { id: requestId }))
  const events = parseJson<ProgressEvent[]>(c.events) ?? []
  return { events: Array.isArray(events) ? events : [], done: asBool(c.done) }
}

// ── execute ───────────────────────────────────────────────────────────────

export interface ExecuteRequest {
  index: string
  dsl: Record<string, unknown>
  /** 首次执行才带：后端可拿它当「问题 → SPL」样例；改排序 / 回放不带。 */
  question?: string
  /** 界面选的时间范围（ISO）。都不给 = 全部时间 = 不改 SPL。 */
  since?: string
  until?: string
}

const HEAD_RE = /^head\s+(\d+)/i
const MAX_ROWS = 1000

/**
 * 界面选了时间范围时它是唯一的时间来源：SPL 里模型写的 `earliest=` / `latest=`
 * 去掉，改由搜索作业的时间边界生效（`replaced`）；SPL 里本来没有的就是 `added`。
 */
export function applyWindow(spl: string, since?: string, until?: string): { spl: string; window: AppliedTimeWindow | null } {
  if (!since && !until) return { spl, window: null }
  const base = baseSearch(spl)
  const re = /(^|\s)(earliest|latest)\s*=\s*("[^"]*"|\S+)/gi
  const stripped = base.replace(re, ' ').replace(/\s+/g, ' ').trim()
  const mode: AppliedTimeWindow['mode'] = stripped === base ? 'added' : 'replaced'
  return {
    spl: joinPipeline(stripped, pipelineTail(spl)),
    window: { since: since ?? null, until: until ?? null, field: '_time', mode },
  }
}

/** SPL 里没写 index、又钉住了一个 index 时补上；`*` / 空 = 不动。 */
function withIndex(spl: string, index: string): string {
  if (!index || index === '*' || /^\s*\|/.test(spl) || /\bindex\s*(=|!=|\s+IN)/i.test(spl)) return spl
  return `index=${index} ${spl}`
}

export async function execute(req: ExecuteRequest, signal?: AbortSignal): Promise<ExecuteResponse> {
  const raw = splOf(req.dsl).trim()
  if (!raw) throw Object.assign(new Error('empty spl'), { status: 400, category: 'client', retryable: false, friendly: 'empty spl' })
  const { spl: windowed, window } = applyWindow(withIndex(raw, req.index), req.since, req.until)
  const head = pipelineTail(windowed).map((c) => HEAD_RE.exec(c)?.[1]).find(Boolean)
  const count = head ? Math.min(MAX_ROWS, Number(head)) : MAX_ROWS
  const fields: Record<string, string> = { name: 'preview', spl: windowed, count: String(count) }
  if (req.since) fields.earliest = req.since
  if (req.until) fields.latest = req.until
  const t0 = Date.now()
  const c = readEntry(await postForm('copilot_preview', fields, { signal }))
  if (!asBool(c.ok)) {
    const message = String(c.error ?? 'search failed')
    const err = new Error(message) as ApiError
    err.status = 400
    err.category = 'client'
    err.retryable = false
    err.friendly = message
    throw err
  }
  const rows = parseJson<Record<string, unknown>[]>(c.rows) ?? []
  const kind = detectKind(rows, windowed)
  const res = toExecuteResponse(rows, {
    total: asNum(c.row_count, rows.length),
    capped: asBool(c.capped),
    kind,
    spl: windowed,
    took: Date.now() - t0,
  })
  if (window) res.time_window = window
  return res
}

// ── kibana-link → Splunk Search ──────────────────────────────────────────

export async function kibanaLink(req: { index: string; dsl: Record<string, unknown> }): Promise<{ url: string }> {
  return { url: searchAppUrl(withIndex(splOf(req.dsl), req.index)) }
}

// ── feedback ──────────────────────────────────────────────────────────────

export async function feedback(req: {
  question: string
  index: string
  dsl?: Record<string, unknown> | null
  correct: boolean
  comment?: string | null
  suggested_dsl?: Record<string, unknown> | null
  prompt_version?: string | null
  dsl_was_edited?: boolean | null
  thread_id?: string | null
}): Promise<{ status: string }> {
  const fields: Record<string, string> = { name: 'feedback', capability: 'nl2spl', rating: req.correct ? 'up' : 'down' }
  if (req.thread_id) fields.thread_id = req.thread_id
  const detail: Record<string, unknown> = {}
  if (req.comment) detail.comment = req.comment
  if (req.suggested_dsl) detail.suggested_spl = splOf(req.suggested_dsl)
  if (req.dsl_was_edited) detail.spl_was_edited = true
  if (Object.keys(detail).length) fields.detail = JSON.stringify(detail).slice(0, 500)
  await postForm('copilot_feedback', fields)
  return { status: 'ok' }
}

// ── conversations ─────────────────────────────────────────────────────────

export interface ConversationSummary {
  id: string
  created_at: number
  last_at: number
  turn_count: number
  first_question: string | null
  last_status?: 'pending' | 'done' | 'failed' | 'aborted' | null
}

export interface ConversationTurn {
  turn_id?: string
  question: string
  dsl?: Record<string, unknown> | null
  explanation?: string
  status?: 'pending' | 'done' | 'failed' | 'aborted'
  error?: { code?: string; message?: string } | null
}

interface ThreadRow {
  thread_id: string
  turns: number
  last_question: string
  last_ts: number
  first_question?: string
  first_ts?: number
}

export async function conversationsList(params?: { limit?: number; offset?: number }): Promise<{ total: number; conversations: ConversationSummary[] }> {
  const c = readEntry(await getJson('copilot_conversations'))
  const rows = parseJson<ThreadRow[]>(c.threads) ?? []
  const all = rows.map((r) => ({
    id: r.thread_id,
    created_at: Number(r.first_ts ?? r.last_ts) || 0,
    last_at: Number(r.last_ts) || 0,
    turn_count: Number(r.turns) || 0,
    first_question: r.first_question || r.last_question || null,
    last_status: null,
  }))
  const offset = params?.offset ?? 0
  const limit = params?.limit ?? all.length
  return { total: all.length, conversations: all.slice(offset, offset + limit) }
}

export async function conversation(id: string): Promise<{ id: string; created_at: string; updated_at: string; turns: ConversationTurn[] }> {
  const c = readEntry(await postForm('copilot_conversations', { name: 'conv', op: 'get', thread_id: id }))
  const rows = parseJson<Array<{ ts: number; question: string; spl: string; confidence: string }>>(c.turns) ?? []
  const iso = (ts: number | undefined) => (ts ? new Date(ts * 1000).toISOString() : '')
  return {
    id,
    created_at: iso(rows[0]?.ts),
    updated_at: iso(rows[rows.length - 1]?.ts),
    turns: rows.map((r, i) => ({
      turn_id: `${id}_${i}`,
      question: r.question,
      dsl: r.spl ? { spl: r.spl } : null,
      explanation: '',
      status: 'done' as const,
    })),
  }
}

export async function conversationDelete(id: string): Promise<{ ok: boolean }> {
  const c = readEntry(await postForm('copilot_conversations', { name: 'conv', op: 'delete', thread_id: id }))
  return { ok: asBool(c.deleted) }
}
