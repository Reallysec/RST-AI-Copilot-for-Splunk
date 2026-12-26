// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 字段字典（copilot_fields handler，无 LLM）。函数名与响应类型照 Elastic 版 api.ts
 * 的 `fieldDict`，页面抄过来不用改调用。差异是 Splunk 语义：没有 mapping，
 * 字段来自近 24h 采样的 `fieldsummary`；一次扫描的对象是 index + sourcetype。
 */
import { asNum, parseJson, postForm, readEntry } from './core'
import { listSourcetypes } from './fields'

export interface FieldDictField {
  name: string
  /** 采样推断：number / ip / time / string（Splunk 没有 mapping 类型）。 */
  type: string
  cardinality_approx: number | null
  samples: Array<{ value: unknown; count: number }>
  /** 该字段出现在多少条采样事件里。 */
  count: number
}

export interface FieldDictResponse {
  index: string
  sourcetype: string
  /** sourcetype 的事件总数（metadata totalCount），不是采样数。 */
  doc_count: number
  /** Elastic 版的「mapping 字段数」在这里是采样事件数。 */
  total_fields_in_mapping: number
  truncated: boolean
  fields: FieldDictField[]
}

interface RawFieldRow {
  field: string
  count: number
  distinct_count: number
  samples: string[]
  values?: Array<{ value: string; count: number }>
  type?: string
}

export async function fieldDict(req: { index: string; sourcetype: string }): Promise<FieldDictResponse> {
  const [resp, sts] = await Promise.all([
    postForm('copilot_fields', { name: 'fields', index: req.index, sourcetype: req.sourcetype }),
    listSourcetypes(req.index).catch(() => []),
  ])
  const c = readEntry(resp)
  const rows = parseJson<RawFieldRow[]>(c.rows) ?? []
  const limit = asNum(c.sample_limit, 500)
  // fieldsummary 不回采样总数；每条事件都带 sourcetype，所以最大的 count 就是它。
  const sampled = rows.reduce((m, r) => Math.max(m, asNum(r.count)), 0)
  const st = sts.find((s) => s.sourcetype === req.sourcetype)
  return {
    index: req.index,
    sourcetype: req.sourcetype,
    doc_count: st ? asNum(st.count) : sampled,
    total_fields_in_mapping: sampled,
    truncated: sampled >= limit,
    fields: rows.map((r) => ({
      name: r.field,
      type: r.type ?? 'string',
      cardinality_approx: asNum(r.distinct_count) || null,
      samples: (r.values ?? r.samples.map((v) => ({ value: v, count: 0 }))).map((v) => ({
        value: v.value,
        count: asNum(v.count),
      })),
      count: asNum(r.count),
    })),
  }
}
