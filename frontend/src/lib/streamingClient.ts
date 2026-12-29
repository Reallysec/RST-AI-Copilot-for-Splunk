// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Elastic 版的 `/api/generate/stream` 是 SSE；本仓的 handler 是 `admin_external`，
 * 响应整体缓冲、不能流（见记忆 admin-external-no-streaming）。这里保留同一套
 * 回调接口（meta → chunk / thinking → done | error），让 ChatPage 一行不改：
 *
 *   • 一次 POST copilot_nl2spl 拿到整份结果；
 *   • 等待期间轮询 copilot_progress（handler 与 agentic 工具进程写的真实阶段：
 *     理解意图 → 生成查询 → 探查 schema / 验证 SPL … → 完成），阶段变化喂给
 *     onThinking，「生成查询」那一档喂一个空 chunk 好让进度条进入「写查询」段；
 *   • 首字超时改成整体超时（默认 180 s，agentic 引擎一轮 30–60 s）。
 */

import { api, type ApiError } from '@/lib/api'
import type { AppliedTimeWindow, TroubleshootReport } from '@/lib/api'
import { translate } from '@/lib/i18n'
import { libCopy } from '@/locales/lib'
import { resolveTurnIndex } from '@/lib/splIndex'

/** 这次查询的索引是怎么定下来的。Splunk 版只有「用户指定」和「模型自己写的」。 */
export interface IndexRouting {
  source: 'given' | 'conversation' | 'name' | 'model' | 'scope'
  reason: string
  considered?: string[]
}

export interface StreamMetaEvent {
  type: 'meta'
  conversation_id?: string | null
  prompt_version?: string | null
  index?: string | null
  routing?: IndexRouting | null
}

export interface StreamChunkEvent {
  type: 'chunk'
  text: string
  provider?: string
}

export interface StreamThinkingEvent {
  type: 'thinking'
  text: string
}

export interface TokenUsage {
  prompt_tokens?: number | null
  completion_tokens?: number | null
  total_tokens?: number | null
}

export interface StreamDoneEvent {
  type: 'done'
  /** `{ spl }`；模型拒答时 null。 */
  dsl: Record<string, unknown> | null
  explanation: string
  confidence: 'low' | 'medium' | 'high'
  confidence_reason?: string | null
  validation_error?: string | null
  duration_ms?: number
  output_chars?: number
  usage?: TokenUsage | null
  conversation_id?: string | null
  time_window?: AppliedTimeWindow | null
  /** 命中响应缓存，没有真的调模型。 */
  cached?: boolean
  /** 解法库里参考过的已验证相似问题。 */
  solutions_used?: Array<{ question: string; score: number }> | null
  /** 追问像纠错句时后端提炼出的事实，等用户点「记住」。 */
  correction_proposal?: { title: string; content: string } | null
  /** 纠错轮：解法库按上一轮的问题记这条 SPL。 */
  correction_of?: string | null
  /** 排错类问题：没有 dsl，直接是排查结果。 */
  troubleshoot?: TroubleshootReport | null
}

export interface StreamErrorEvent {
  type: 'error'
  message: string
  code?: string
  params?: Record<string, unknown>
}

export type StreamEvent =
  | StreamMetaEvent
  | StreamChunkEvent
  | StreamThinkingEvent
  | StreamDoneEvent
  | StreamErrorEvent

export interface StreamGenerateRequest {
  index?: string
  question: string
  conversation_id?: string | null
  since?: string
  until?: string
}

export interface StreamCallbacks {
  onMeta?: (e: StreamMetaEvent) => void
  onChunk?: (e: StreamChunkEvent) => void
  onThinking?: (e: StreamThinkingEvent) => void
  onDone?: (e: StreamDoneEvent) => void
  onError?: (message: string, code?: string) => void
}

const PROGRESS_POLL_MS = 1000
const GENERATE_TIMEOUT_MS = 180_000
/** handler 里写进度的阶段名（copilot_nl2spl_handler / tools.py）。 */
const WRITING_PHASE = /生成查询|generat/i

function requestId(): string {
  return typeof crypto !== 'undefined' && 'randomUUID' in crypto
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`
}

/**
 * Start a generate. Returns an AbortController; call .abort() to cancel the
 * request and stop polling.
 */
export function streamGenerate(req: StreamGenerateRequest, cb: StreamCallbacks): AbortController {
  const ctrl = new AbortController()
  void runGenerate(req, cb, ctrl).catch((e: unknown) => {
    if ((e as { name?: string })?.name === 'AbortError' || ctrl.signal.aborted) return
    cb.onError?.(e instanceof Error ? e.message : String(e))
  })
  return ctrl
}

async function runGenerate(req: StreamGenerateRequest, cb: StreamCallbacks, ctrl: AbortController): Promise<void> {
  const rid = requestId()
  const t0 = Date.now()
  const timer = window.setTimeout(() => ctrl.abort(), GENERATE_TIMEOUT_MS)
  let seen = 0
  let writing = false
  const poll = window.setInterval(() => {
    void api
      .getProgress(rid)
      .then(({ events }) => {
        if (ctrl.signal.aborted) return
        for (const ev of events.slice(seen)) {
          if (ev.done) continue
          if (!writing && WRITING_PHASE.test(ev.phase)) {
            writing = true
            cb.onChunk?.({ type: 'chunk', text: '' })
          }
          cb.onThinking?.({ type: 'thinking', text: `${ev.phase}${ev.detail ? `：${ev.detail}` : ''}\n` })
        }
        seen = events.length
      })
      .catch(() => {
        /* 进度是锦上添花：SHC 上可能落不到同一台，拿不到就只显示计时。 */
      })
  }, PROGRESS_POLL_MS)
  const settled = { done: false }
  try {
    const r = await api.generate({
      question: req.question,
      index: req.index || undefined,
      conversation_id: req.conversation_id ?? null,
      request_id: rid,
      signal: ctrl.signal,
    })
    if (ctrl.signal.aborted) return
    // 没钉索引时，模型写在 SPL 里的 `index=` 就是这一轮的索引：执行、Splunk
    // Search 链接、0 命中回捞（按索引查数据跨度）全都读 turn.index。
    const resolved = resolveTurnIndex(req.index, r.spl)
    cb.onMeta?.({
      type: 'meta',
      conversation_id: r.thread_id,
      prompt_version: r.prompt_version,
      index: resolved.index,
      routing: resolved.fromSpl ? { source: 'model', reason: translate(libCopy, 'routingModelWroteIndex') } : null,
    })
    settled.done = true
    cb.onDone?.({
      type: 'done',
      dsl: r.refused || !r.spl ? null : { spl: r.spl },
      explanation: r.explanation,
      confidence: r.confidence,
      confidence_reason: r.confidence_reason || null,
      validation_error: r.refused ? r.explanation || null : null,
      duration_ms: Date.now() - t0,
      output_chars: r.spl.length || undefined,
      conversation_id: r.thread_id,
      cached: r.cached,
      time_window: null,
      solutions_used: r.solutions_used ?? null,
      correction_proposal: r.correction_proposal ?? null,
      correction_of: r.correction_of ?? null,
      troubleshoot: r.troubleshoot ?? null,
    })
  } catch (e) {
    if (ctrl.signal.aborted) {
      // 整体超时：abort 是我们自己触发的，要把它说成超时而不是「已中断」。
      if (Date.now() - t0 >= GENERATE_TIMEOUT_MS && !settled.done) cb.onError?.(translate(libCopy, 'friendlyTimeout'), 'timeout')
      return
    }
    settled.done = true
    const err = e as ApiError
    cb.onError?.(err.message || translate(libCopy, 'scBrokenGenerate'), err.code)
  } finally {
    window.clearTimeout(timer)
    window.clearInterval(poll)
  }
}
