// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Cross-index search scope — the answer to "我不知道数据在哪个索引里".
 *
 * the Elastic edition builds a comma list of the busiest indices; Splunk has a native one-word
 * scope (`index=*`, the picker's ALL_INDEXES), so the scope string is `*`.
 * Same two uses as the Elastic edition:
 *   • the 全部日志 option in the picker;
 *   • the 0-hit rescue — re-probe the same search across every index and
 *     report which one actually holds the data.
 */

import { api, type ExecuteResponse } from '@/lib/api'
import { ALL_INDEXES } from '@/components/IndexCombobox'
import { baseSearch, splQuery } from '@/lib/execSpl'
import { translate } from '@/lib/i18n'
import { libCopy } from '@/locales/lib'
import { componentsCopy } from '@/locales/components'

export interface ScopeIndex {
  name: string
  doc_count: number
}

/** `*` when there is more than one index to search; the lone index otherwise. */
export function buildScope(indices: ScopeIndex[]): string {
  const usable = indices.filter((i) => !i.name.startsWith('_'))
  if (usable.length > 1) return ALL_INDEXES
  return usable[0]?.name ?? ''
}

/** True when `value` names more than one target (a scope rather than one index). */
export function isMultiIndex(value: string): boolean {
  return value === ALL_INDEXES || value.includes(',') || value.includes('*')
}

/** Short label for a scope. */
export function scopeLabel(value: string): string {
  if (!isMultiIndex(value)) return value
  if (value === ALL_INDEXES) return translate(componentsCopy, 'allLogs')
  const n = value.split(',').filter(Boolean).length
  return n > 1 ? translate(libCopy, 'scopeAllLogs', { n }) : value
}

/** Replace the search's own `index=…` terms with the scope, or prepend one. */
export function rescope(base: string, scope: string): string {
  const stripped = base
    .replace(/(^|\s)(NOT\s+)?index\s*(=|!=)\s*("[^"]*"|\S+)/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  const target = scope === ALL_INDEXES ? 'index=*' : scope.includes(',') ? `index IN (${scope.split(',').filter(Boolean).join(',')})` : `index=${scope}`
  return `${target} ${stripped}`.trim()
}

/**
 * Turn a query into a "which index holds this?" probe: same search terms over
 * the whole scope, counted per index. One request, no events transferred.
 */
export function buildProbeDsl(dsl: Record<string, unknown>, scope: string = ALL_INDEXES): Record<string, unknown> {
  const spl = typeof dsl.spl === 'string' ? dsl.spl : ''
  return splQuery(`${rescope(baseSearch(spl), scope)} | stats count by index`)
}

export interface IndexHitCount {
  index: string
  count: number
}

/** Read the probe's rows back out. Returns [] for any other response shape. */
export function parseProbe(result: ExecuteResponse): IndexHitCount[] {
  return (result.hits?.hits ?? [])
    .map((h) => h._source ?? {})
    .filter((r) => typeof r.index === 'string')
    .map((r) => ({ index: r.index as string, count: Number(r.count) || 0 }))
    .filter((b) => b.count > 0)
    .sort((a, b) => b.count - a.count)
}

/**
 * Which indices the rows on THIS page came from. Counts the returned page, not
 * the whole result set — callers must word it that way.
 */
export function hitsDistribution(result: ExecuteResponse): IndexHitCount[] {
  const counts = new Map<string, number>()
  for (const h of result.hits?.hits ?? []) {
    const name = h._index
    if (!name) continue
    counts.set(name, (counts.get(name) ?? 0) + 1)
  }
  return [...counts.entries()]
    .map(([index, count]) => ({ index, count }))
    .sort((a, b) => b.count - a.count)
}

let scopeCache: Promise<string> | null = null

export function fetchScope(): Promise<string> {
  scopeCache ??= api
    .indices()
    .then((r) => buildScope(r.indices))
    .catch(() => '')
  return scopeCache
}

export function resetScopeCache(): void {
  scopeCache = null
}
