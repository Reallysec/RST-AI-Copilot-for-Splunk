// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 查询执行的结果形状。Elastic 版的 ExecuteResponse 是 ES 的 `{hits, aggregations}`；
 * ResultTable / csv / hitKey 都按它写。Splunk 的结果是扁平的 `rows[] + fields[]`，
 * 这里把它装进同一个形状：每行 = 一条 hit（`_source` = 行），`stats` 结果同样是
 * 表（聚合表），事件结果是明细表 —— 两者的区别只在 `kind`，列顺序来自 `fields`。
 * 不走 `aggregations`：Splunk 没有桶树，SPL 的 stats 已经把它摊平了。
 */
import { isStatsSpl } from '@/lib/execSpl'

export interface AppliedTimeWindow {
  since?: string | null
  until?: string | null
  field?: string | null
  mode?: 'added' | 'replaced' | 'intersected' | 'question_wins'
  question_text?: string | null
  unsupported?: boolean
}

export interface ExecuteResponse {
  hits?: {
    total?: { value?: number; relation?: string } | number
    hits?: Array<{ _id?: string; _index?: string; _source?: Record<string, unknown> }>
  }
  aggregations?: Record<string, unknown>
  took?: number
  time_window?: AppliedTimeWindow
  /** Splunk：结果是 stats 聚合表还是事件明细表。 */
  kind?: 'stats' | 'events'
  /** Splunk：字段顺序（stats 的列序 / 事件的已提取字段）。 */
  fields?: string[]
  /** 试跑时被截断（`| head N`）。 */
  capped?: boolean
  [k: string]: unknown
}

export type SplunkRow = Record<string, unknown>

/** 有转换命令（stats / chart …）的是聚合表；`table` / `fields` 只是挑列，
    streamstats / eventstats 只给每行加列，行仍是事件。
    没有 SPL 可看时按有没有 `_raw` 猜。 */
export function detectKind(rows: SplunkRow[], spl?: string): 'stats' | 'events' {
  if (spl) return isStatsSpl(spl) ? 'stats' : 'events'
  return rows.length > 0 && '_raw' in rows[0] ? 'events' : 'stats'
}

export function toExecuteResponse(
  rows: SplunkRow[],
  opts: { fields?: string[]; total?: number; capped?: boolean; kind?: 'stats' | 'events'; spl?: string; took?: number } = {},
): ExecuteResponse {
  const kind = opts.kind ?? detectKind(rows, opts.spl)
  const fields = opts.fields?.length ? opts.fields : rows.length ? Object.keys(rows[0]) : []
  return {
    kind,
    fields,
    capped: opts.capped,
    took: opts.took,
    hits: {
      total: { value: opts.total ?? rows.length, relation: opts.capped ? 'gte' : 'eq' },
      hits: rows.map((r, i) => ({
        _id: typeof r._cd === 'string' ? r._cd : typeof r._bkt === 'string' ? `${r._bkt}:${i}` : String(i),
        _index: typeof r.index === 'string' ? r.index : undefined,
        _source: r,
      })),
    },
  }
}
