// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Why a search with zero results found nothing.
 *
 * A model that guesses `"OOM"` when the log says "Out of memory" produces a
 * search that is valid, runs fine and returns nothing — indistinguishable on
 * screen from "this really did not happen". Dropping that one term returns the
 * two rows that are the actual answer. So on 0 hits the product checks: drop
 * each top-level term of the base search in turn and report the ones that
 * would have found something.
 *
 * the Elastic edition walks an ES bool tree; here the unit is a term of the base search (the
 * part before the first `|`): `field=value`, `NOT x`, `"a phrase"`, a `( … )`
 * group. `index=` / `earliest=` / `latest=` are never dropped — they are the
 * scope, not a guess.
 */

import { baseSearch, joinPipeline, pipelineTail, splOf, splQuery } from '@/lib/execSpl'
import type { ExecuteResponse } from '@/lib/api'

export interface Relaxation {
  /** The term that was dropped, as written. */
  label: string
  /** The original query with that one term removed. */
  query: Record<string, unknown>
}

/** Cap the probes: each one is a real search. */
const MAX_RELAXATIONS = 6

/** Split a base search into top-level terms; `NOT` sticks to what follows it. */
export function splitTerms(base: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: '"' | "'" | null = null
  let depth = 0
  const flush = () => {
    if (cur.trim()) out.push(cur.trim())
    cur = ''
  }
  for (let i = 0; i < base.length; i++) {
    const ch = base[i]
    if (quote) {
      cur += ch
      if (ch === '\\' && i + 1 < base.length) cur += base[++i]
      else if (ch === quote) quote = null
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      cur += ch
    } else if (ch === '(' || ch === '[') {
      depth++
      cur += ch
    } else if (ch === ')' || ch === ']') {
      depth = Math.max(0, depth - 1)
      cur += ch
    } else if (/\s/.test(ch) && depth === 0) flush()
    else cur += ch
  }
  flush()
  // `NOT foo` and `field = value` (spaces around `=`) are one term each.
  const merged: string[] = []
  for (let i = 0; i < out.length; i++) {
    let t = out[i]
    if (/^NOT$/i.test(t) && i + 1 < out.length) t = `${t} ${out[++i]}`
    while (i + 1 < out.length && (/[=<>!]$/.test(t) || /^[=<>!]/.test(out[i + 1]))) t = `${t}${out[++i]}`
    merged.push(t)
  }
  return merged
}

const PINNED = /^(index|earliest|latest|_index_earliest|_index_latest)\s*(=|!=)/i
const CONNECTOR = /^(AND|OR)$/i

/**
 * The relaxations worth probing: one per droppable term. A base search whose
 * top level is a disjunction (`a OR b`) is left alone — dropping one side of
 * an OR widens the result rather than narrowing it, and the probe would say
 * nothing useful.
 */
export function relaxations(dsl: Record<string, unknown>): Relaxation[] {
  const spl = splOf(dsl)
  const base = baseSearch(spl)
  const tail = pipelineTail(spl)
  const terms = splitTerms(base)
  if (terms.some((t) => /^OR$/i.test(t))) return []
  const droppable = terms
    .map((t, i) => ({ t, i }))
    .filter(({ t }) => !PINNED.test(t) && !CONNECTOR.test(t))
  // With a single term there is nothing left to search once it goes.
  if (droppable.length < 1 || terms.filter((t) => !CONNECTOR.test(t)).length < 2) return []
  return droppable.slice(0, MAX_RELAXATIONS).map(({ t, i }) => {
    const rest = terms.filter((_, j) => j !== i)
    // Drop a connector left dangling next to the hole.
    const cleaned = rest.filter((x, j) => !(CONNECTOR.test(x) && (j === 0 || j === rest.length - 1 || CONNECTOR.test(rest[j - 1] ?? ''))))
    return { label: t, query: splQuery(joinPipeline(cleaned.join(' '), tail)) }
  })
}

/** The turn's generation once the analyst re-ran a relaxation: the relaxed
    query is its SPL from then on (sort / size reruns, explain / triage
    hand-offs mask the rows by the SPL that produced them). */
export function relaxedGen<G extends { dsl?: Record<string, unknown> | null }>(
  gen: G | null,
  query: Record<string, unknown>,
): G | null {
  return gen ? { ...gen, dsl: query } : gen
}

/** Count the base events of a relaxed query — no rows transferred. */
export function buildRelaxProbe(query: Record<string, unknown>): Record<string, unknown> {
  return splQuery(`${baseSearch(splOf(query))} | stats count`)
}

/** Read a `| stats count` probe back. */
export function probeCount(r: ExecuteResponse): number {
  const row = r.hits?.hits?.[0]?._source
  return Number(row?.count) || 0
}

// ── Dead branches ──────────────────────────────────────────────────────────
// the Elastic edition counts every `should` branch of a cross-index question in one filters
// agg and flags the ones that matched nothing while the total looked healthy.
// ponytail: an SPL equivalent needs a search→eval rewrite of each OR branch
// (`| eval b=case(match(...))`) — skipped; these stay empty so the page's
// dead-branch block never renders. Add when a customer question with a
// top-level OR silently half-answers.

export interface ShouldBranch {
  key: string
  label: string
}

export interface DeadBranch extends ShouldBranch {
  relaxations: Relaxation[]
}

// Typed as the eventual signatures; the stubs ignore their arguments.
export const shouldBranches: (dsl: Record<string, unknown>) => ShouldBranch[] = () => []

export const buildBranchProbe: (dsl: Record<string, unknown>) => Record<string, unknown> | null = () => null

export const deadBranches: (dsl: Record<string, unknown>, probe: ExecuteResponse) => DeadBranch[] = () => []
