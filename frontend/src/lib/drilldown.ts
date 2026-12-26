// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Stats-row drill-down: rebuild the SAME search with one row's `by` values
 * appended and the stats dropped, so what comes back is exactly "the events
 * behind this number" rather than a fresh guess.
 *
 * `bucket` is the stats row; every non-numeric column that is not the count
 * column is treated as a `by` field. `aggName` / `nextKey` are the Elastic edition's ES
 * bucket-tree coordinates — unused here, kept so ChatPage's call site is
 * unchanged.
 */

import { baseSearch, joinPipeline, pipelineTail, splOf, splQuery } from '@/lib/execSpl'

export interface DrillDown {
  /** Executable SPL: original search AND the row's constraint, events only. */
  dsl: Record<string, unknown>
  /** Human label for the drill banner, e.g. `src = 10.0.0.5`. */
  label: string
}

const COUNT_COLS = /^(count|dc|distinct_count|sum|avg|min|max|percent|values|list|earliest|latest|first|last)(\(|_|$)/i

function quote(v: string): string {
  return /^[\w.:/-]+$/.test(v) ? v : `"${v.replace(/"/g, '\\"')}"`
}

export function buildDrillDsl(
  base: Record<string, unknown>,
  _aggName: string,
  bucket: Record<string, unknown>,
  _nextKey: unknown,
  size: number,
): DrillDown | null {
  const spl = splOf(base)
  const keys = Object.entries(bucket)
    .filter(([k, v]) => !k.startsWith('_') && !COUNT_COLS.test(k) && typeof v === 'string' && v !== '')
    .slice(0, 4) as Array<[string, string]>
  // A generating-command pipeline (`| tstats …`) has no events to drill into.
  if (keys.length === 0 || !baseSearch(spl)) return null
  const tail = pipelineTail(spl)
  // Keep the pre-stats commands (eval / rex / rename) the row's values depend on.
  const statsAt = tail.findIndex((c) => /^(stats|chart|timechart|top|rare|tstats|eventcount)\b/i.test(c))
  const kept = statsAt >= 0 ? tail.slice(0, statsAt) : tail
  const clause = keys.map(([k, v]) => `${k}=${quote(v)}`).join(' ')
  return {
    dsl: splQuery(joinPipeline(baseSearch(spl), [...kept, `search ${clause}`, `head ${size}`])),
    label: keys.map(([k, v]) => `${k} = ${v}`).join(' · '),
  }
}
