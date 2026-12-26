// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * How far the data in an index actually reaches.
 *
 * A live test asked "最近 30 天登录失败的事件" against an index whose newest
 * event was weeks old. The product said nothing about that and the 0-hit
 * handling went straight to blaming the index — when the real answer was "you
 * asked about a window that is almost entirely after the data ends". A stale
 * index is the most common cause of an empty result in a customer deployment.
 *
 * Costs one `tstats` over the scope, not one search per index.
 */

import { api, type ExecuteResponse } from '@/lib/api'
import { ALL_INDEXES } from '@/components/IndexCombobox'
import { splOf, splQuery } from '@/lib/execSpl'

export interface TimeRange {
  /** Epoch millis of the oldest / newest event. */
  lo: number
  hi: number
}

/** One request: min/max `_time` per index from the index-time summaries. */
export function buildRangeDsl(scope: string = ALL_INDEXES): Record<string, unknown> {
  const where = scope === ALL_INDEXES ? 'index=*' : scope.includes(',') ? `index IN (${scope})` : `index=${scope}`
  return splQuery(`| tstats min(_time) as lo max(_time) as hi where ${where} by index`)
}

export function parseRanges(result: ExecuteResponse): Record<string, TimeRange> {
  const out: Record<string, TimeRange> = {}
  for (const h of result.hits?.hits ?? []) {
    const r = h._source ?? {}
    if (typeof r.index !== 'string') continue
    const lo = Number(r.lo)
    const hi = Number(r.hi)
    if (!Number.isFinite(lo) || !Number.isFinite(hi)) continue
    out[r.index] = { lo: lo * 1000, hi: hi * 1000 }
  }
  return out
}

/** `2026-08-08` — the precision an operator needs when judging staleness. */
export function formatDay(ms: number): string {
  const d = new Date(ms)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`
}

export function formatRange(r: TimeRange): string {
  return `${formatDay(r.lo)} → ${formatDay(r.hi)}`
}

const UNITS: Record<string, number> = {
  s: 1000, sec: 1000, secs: 1000, second: 1000, seconds: 1000,
  m: 60_000, min: 60_000, minute: 60_000, minutes: 60_000,
  h: 3_600_000, hr: 3_600_000, hrs: 3_600_000, hour: 3_600_000, hours: 3_600_000,
  d: 86_400_000, day: 86_400_000, days: 86_400_000,
  w: 604_800_000, week: 604_800_000, weeks: 604_800_000,
  mon: 30 * 86_400_000, month: 30 * 86_400_000, months: 30 * 86_400_000,
  y: 365 * 86_400_000, yr: 365 * 86_400_000, year: 365 * 86_400_000, years: 365 * 86_400_000,
}

/**
 * Resolve the subset of Splunk time modifiers the generator actually emits:
 * `now`, `-30d`, `-1h@h`, `@d`, `+1d`, an epoch (seconds or millis) or an ISO
 * string. Returns null for anything else rather than guessing — a wrong
 * resolution would produce a confidently wrong "your window is stale" claim.
 */
export function resolveDateMath(expr: unknown, now: number = Date.now()): number | null {
  if (typeof expr === 'number') {
    if (!Number.isFinite(expr)) return null
    return expr < 1e11 ? expr * 1000 : expr
  }
  if (typeof expr !== 'string') return null
  let s = expr.trim().replace(/^"|"$/g, '')
  if (!s) return null
  if (s === 'now' || s === 'now()') return now
  if (/^\d+(\.\d+)?$/.test(s)) return resolveDateMath(Number(s), now)
  // Snap-to (`@d`, `-7d@d`) only widens the window backwards; drop it.
  s = s.replace(/@[a-z0-9+-]+$/i, '')
  if (!s || s === '-' || s === '+') return now
  const m = /^([+-])(\d+)([a-z]+)$/i.exec(s)
  if (m) {
    const unit = UNITS[m[3].toLowerCase()]
    if (!unit) return null
    const delta = Number(m[2]) * unit
    return m[1] === '-' ? now - delta : now + delta
  }
  const parsed = Date.parse(s)
  return Number.isNaN(parsed) ? null : parsed
}

/** The `earliest=` of the search, resolved to millis. */
export function extractQueryStart(
  dsl: Record<string, unknown>,
  now: number = Date.now(),
): number | null {
  const spl = splOf(dsl)
  const m = /\bearliest\s*=\s*("[^"]*"|\S+)/i.exec(spl)
  if (!m) return null
  return resolveDateMath(m[1], now)
}

/**
 * Did the question ask about a window that ends after the data does?
 * Only true when the query starts strictly after the newest event — that is
 * the case where the empty result is fully explained by staleness.
 */
export function isWindowAfterData(queryStart: number | null, range: TimeRange | null): boolean {
  if (queryStart === null || !range) return false
  return queryStart > range.hi
}

/* 未来的日志不存在。索引里出现比当前时间还晚的数据，只有两个原因：采集端把本地
   时间当 UTC 写入（整体偏移，常见是 8 小时），或者数据源主机时钟快了。

   为什么单独判它：这种情况下「最近 1 小时」查出 0 条，而 `isWindowAfterData`
   不会触发 —— 查询起点（-1h）确实早于数据终点（now+8h）。

   容差 5 分钟：几分钟的领先是正常的时钟微漂和采集抖动。 */
export const FUTURE_TOLERANCE_MS = 5 * 60_000

export function dataReachesIntoFuture(
  range: TimeRange | null,
  now: number = Date.now(),
): boolean {
  return !!range && range.hi > now + FUTURE_TOLERANCE_MS
}

/** 领先多少小时 —— 接近整数小时（尤其 8）基本可以断定是时区，不是时钟漂移。 */
export function hoursAhead(range: TimeRange, now: number = Date.now()): number {
  return (range.hi - now) / 3_600_000
}

/* Ranges are per index and move only as fast as ingestion; one fetch per page
 * load is plenty. */
let cache: Promise<Record<string, TimeRange>> | null = null

export function fetchTimeRanges(scope: string): Promise<Record<string, TimeRange>> {
  cache ??= api
    .execute({ index: scope, dsl: buildRangeDsl(scope) })
    .then((r) => parseRanges(r))
    .catch(() => ({}))
  return cache
}

export function resetTimeRangeCache(): void {
  cache = null
}
