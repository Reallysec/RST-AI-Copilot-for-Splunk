// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Final shaping of a generated SPL right before execution — the Elastic edition's execDsl.ts
 * with the query language swapped.
 *
 * The query travels through the page as `Record<string, unknown>` (the Elastic edition's DSL
 * object) so ChatPage needed no type surgery; here that object is `{ spl }`.
 * `splOf` / `splQuery` are the two ends of that envelope. Every other helper
 * works on the pipeline: the first segment is the search (the terms), the rest
 * are commands.
 */

import type { SortDir } from '@/components/ResultTable'
import { translate } from '@/lib/i18n'
import { libCopy } from '@/locales/lib'

export function splOf(dsl: Record<string, unknown> | null | undefined): string {
  const v = dsl?.spl
  return typeof v === 'string' ? v : ''
}

export function splQuery(spl: string): Record<string, unknown> {
  return { spl }
}

/** Split on top-level `|` — not inside quotes, not inside a `[subsearch]`. */
export function splitPipeline(spl: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: '"' | "'" | null = null
  let depth = 0
  for (let i = 0; i < spl.length; i++) {
    const ch = spl[i]
    if (quote) {
      cur += ch
      if (ch === '\\' && i + 1 < spl.length) cur += spl[++i]
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") quote = ch
    else if (ch === '[') depth++
    else if (ch === ']') depth = Math.max(0, depth - 1)
    else if (ch === '|' && depth === 0) {
      out.push(cur)
      cur = ''
      continue
    }
    cur += ch
  }
  out.push(cur)
  return out.map((s) => s.trim())
}

/** The search terms (first segment) with a leading `search` keyword dropped. */
export function baseSearch(spl: string): string {
  const first = splitPipeline(spl)[0] ?? ''
  return first.replace(/^search\s+/i, '').trim()
}

/** Commands after the search, each without its leading `|`. */
export function pipelineTail(spl: string): string[] {
  const segs = splitPipeline(spl)
  // A pipeline that starts with `|` (tstats / inputlookup) has an empty head.
  return segs.slice(1).filter(Boolean)
}

export function joinPipeline(base: string, tail: string[]): string {
  const head = base.trim()
  const rest = tail.filter(Boolean).map((c) => `| ${c}`).join(' ')
  return head ? (rest ? `${head} ${rest}` : head) : rest
}

// Commands whose output rows are groups (xyseries / transpose pivot a table,
// the si* commands are summary-index stats). streamstats / eventstats keep the
// events (a running count is still one row per event), and table / fields /
// eval / sort only reshape what came before.
const STATS_CMD = /^(stats|chart|timechart|top|rare|tstats|eventcount|metadata|dbinspect|transaction|sistats|sichart|sitimechart|sitop|sirare|geostats|mstats|xyseries|transpose)\b/i
// untable turns a table back into one row per value.
const ROWS_CMD = /^untable\b/i

/** True when the result is a table of computed rows rather than raw events:
    the last command that decides it is a grouping one. */
export function isStatsSpl(spl: string): boolean {
  const last = pipelineTail(spl).reverse().find((c) => STATS_CMD.test(c) || ROWS_CMD.test(c))
  return last !== undefined && STATS_CMD.test(last)
}

/**
 * Inject the chosen size + a real sort, so the table reflects a true top-N over
 * the whole match set rather than a client-side reorder of the first N rows.
 * A `| head` the model already wrote is respected (LLM Top-N, a hand-edit).
 */
export function buildExecDsl(
  base: Record<string, unknown>,
  size: number,
  sort: { col: string; dir: SortDir } | null,
): Record<string, unknown> {
  let spl = splOf(base).trim()
  if (!spl) return { ...base }
  // `sort 0` = no result cap; the cap is `head`'s job and only for events.
  if (sort) spl = `${spl} | sort 0 ${sort.dir === 'desc' ? '-' : '+'}${sort.col}`
  const hasHead = pipelineTail(spl).some((c) => /^head\b/i.test(c))
  if (!hasHead && !isStatsSpl(spl) && size > 0) spl = `${spl} | head ${size}`
  return { ...base, spl }
}

/** Per-generation cost line: elapsed time + tokens (or output chars). */
export function genCostText(c: {
  duration_ms?: number
  output_chars?: number
  usage?: {
    prompt_tokens?: number | null
    completion_tokens?: number | null
    total_tokens?: number | null
  } | null
}): string {
  const parts: string[] = []
  if (c.duration_ms != null) parts.push(`${(c.duration_ms / 1000).toFixed(1)}s`)
  const u = c.usage
  if (u && u.total_tokens != null) {
    const io =
      u.prompt_tokens != null && u.completion_tokens != null
        ? ` (in ${u.prompt_tokens}/out ${u.completion_tokens})`
        : ''
    parts.push(`${u.total_tokens} tok${io}`)
  } else if (c.output_chars != null) {
    parts.push(translate(libCopy, c.output_chars === 1 ? 'outputCharsOne' : 'outputChars', { n: c.output_chars }))
  }
  return parts.join(' · ')
}
