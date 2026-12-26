// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 日志解读（copilot_explain）。Elastic 版有两个入口 —— 单条文档 explainLog、整份结果
 * explainResult —— 后端是同一个 prompt，这里也走同一个 handler。
 */
import { parseJson, postForm, readEntry, resultFields } from './core'
import { getLang } from '@/lib/i18n'

/** What the explain prompt returns per field (copilot_prompts.py). */
export interface ExplainKeyField {
  name?: string
  value?: unknown
  why?: string
  /** Older spelling, kept readable for anything archived that way. */
  field?: string
  meaning?: string
}

/** One key field as display strings. Archived records read `field`/`meaning`
 *  here while the prompt writes `name`/`why`, so every field name came out
 *  blank in Analysis Records. */
export function keyFieldText(f: ExplainKeyField): { name: string; value: string; why: string } {
  const str = (v: unknown) => (v === undefined || v === null ? '' : String(v))
  return { name: str(f.name ?? f.field), value: str(f.value), why: str(f.why ?? f.meaning) }
}

export interface ExplainResponse {
  summary?: string
  log_type?: string
  key_fields?: ExplainKeyField[]
  indicators?: string[]
  investigation?: string[]
  /** copilot_splcheck marks on investigation steps, by item index (2.0.17) */
  spl_check?: Record<string, { spl: string; kind?: string; error?: string; index?: string }[]>
  severity?: 'info' | 'low' | 'medium' | 'high' | 'critical'
  confidence?: 'low' | 'medium' | 'high'
  [k: string]: unknown
}

async function explain(
  event: string,
  sourcetype?: string,
  signal?: AbortSignal,
  resultSpl?: string | null,
): Promise<ExplainResponse> {
  void signal // ponytail: admin_external 是一次性 POST，没有可中断的流
  const fields: Record<string, string> = { name: 'explain', event, lang: getLang(), ...resultFields(resultSpl) }
  if (sourcetype) fields.sourcetype = sourcetype
  const c = readEntry(await postForm('copilot_explain', fields))
  const r = parseJson<ExplainResponse>(c.analysis)
  if (!r) throw new Error('AI 返回的分析不是合法 JSON')
  return r
}

export function explainLog(
  req: { index?: string; doc: Record<string, unknown>; resultSpl?: string | null },
  signal?: AbortSignal,
): Promise<ExplainResponse> {
  const st = req.doc.sourcetype ?? req.doc._sourcetype
  const raw = req.doc._raw
  // 有原文就解读原文（模型对 k=v 串比对 JSON 更准），否则整个字段表。
  const event = typeof raw === 'string' && raw ? raw : JSON.stringify(req.doc)
  return explain(event, typeof st === 'string' ? st : undefined, signal, req.resultSpl)
}

export async function explainResult(
  req: {
    index?: string
    question?: string
    spl?: string
    dsl?: Record<string, unknown>
    aggregations?: Record<string, unknown> | null
    sample_hits?: Record<string, unknown>[]
    total?: number | null
  },
  signal?: AbortSignal,
): Promise<ExplainResponse> {
  void signal
  // 同一个 handler 的 op=explain_result：输入是问题 + SPL + 样本行，prompt 解读的
  // 是整份结果（结论 / 可信度 / 下一步），输出形状与单条解读相同。
  const spl = req.spl ?? (typeof req.dsl?.spl === 'string' ? req.dsl.spl : '')
  const fields: Record<string, string> = {
    name: 'explain',
    op: 'explain_result',
    lang: getLang(),
    spl,
    question: req.question ?? '',
    sample_rows: JSON.stringify((req.sample_hits ?? []).slice(0, 5)),
  }
  if (req.index) fields.index = req.index
  if (req.total != null) fields.total = String(req.total)
  const c = readEntry(await postForm('copilot_explain', fields))
  const r = parseJson<ExplainResponse>(c.analysis)
  if (!r) throw new Error('AI 返回的分析不是合法 JSON')
  return r
}

/* ── SPL 解释与优化（copilot_explain op=explain_spl，与 `| splexplain` 同核心） ── */
export interface SplExplainRisk {
  kind: string
  detail: string
}
export interface SplExplainResponse {
  summary?: string
  steps?: { segment: string; does: string }[]
  risks?: SplExplainRisk[]
  optimized_spl?: string
  why?: string[]
  equivalent?: boolean
  estimated_gain?: 'none' | 'low' | 'medium' | 'high'
}

export async function explainSpl(spl: string): Promise<SplExplainResponse> {
  const c = readEntry(await postForm('copilot_explain', { name: 'explain', op: 'explain_spl', spl, lang: getLang() }))
  const r = parseJson<SplExplainResponse>(c.analysis)
  if (!r) throw new Error('AI 返回的分析不是合法 JSON')
  return r
}
