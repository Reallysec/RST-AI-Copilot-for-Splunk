// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 资产台账（copilot_enrich）。Elastic 版是 `/api/admin/enrichment/{status,summary,entries,
 * assets,identities}`；这里 GET op=status/summary/entries，POST op=import_*。
 * 形状照 Elastic 版的 EnrichmentEntry / EnrichmentSummary，页面不改。
 *
 * Splunk 语义：ES 版的 `.rst_copilot_assets` 索引 = KV `copilot_assets`；ES Entity
 * Store = Splunk ES 的 asset_lookup_by_str / identity_lookup_expanded（`sources.es_lookup`）。
 */
import { asNum, getJson, parseJson, postForm, readEntry } from './core'

export interface EnrichmentEntry {
  id: string
  name?: string
  criticality?: string
  category?: string
  owner?: string
  department?: string
  /** 资产：归一化后的主机键。 */
  keys?: string[]
  /** 资产：归一化后的 IP。 */
  ip?: string
  /** 身份：归一化后的用户名。 */
  user_key?: string
}

export interface EnrichmentSummary {
  counts: { assets: number; identities: number }
  coverage: {
    sampled: number
    with_subject: number
    matched: number
    /** null = 抽样里没有带主体的告警，说不上覆盖率（不是 0%）。 */
    ratio: number | null
  }
}

export async function enrichmentStatus(): Promise<{ sources: Record<string, boolean> }> {
  const c = readEntry(await getJson('copilot_enrich', { op: 'status' }))
  return { sources: parseJson<Record<string, boolean>>(c.sources) ?? {} }
}

export async function enrichmentSummary(): Promise<EnrichmentSummary> {
  const c = readEntry(await getJson('copilot_enrich', { op: 'summary' }))
  return {
    counts: parseJson<EnrichmentSummary['counts']>(c.counts) ?? { assets: 0, identities: 0 },
    coverage:
      parseJson<EnrichmentSummary['coverage']>(c.coverage) ??
      { sampled: 0, with_subject: 0, matched: 0, ratio: null },
  }
}

export async function enrichmentEntries(params: {
  kind: 'assets' | 'identities'
  q?: string
  limit?: number
  after?: number
}): Promise<{ total: number; rows: EnrichmentEntry[]; next: number | null }> {
  const qs: Record<string, string> = { op: 'entries', kind: params.kind }
  if (params.q) qs.q = params.q
  if (params.limit) qs.limit = String(params.limit)
  if (params.after) qs.after = String(params.after)
  const c = readEntry(await getJson('copilot_enrich', qs))
  return {
    total: asNum(c.total),
    rows: parseJson<EnrichmentEntry[]>(c.rows) ?? [],
    next: c.next === '' || c.next == null ? null : asNum(c.next),
  }
}

async function importCsv(op: 'import_assets' | 'import_identities', csv: string) {
  const c = readEntry(await postForm('copilot_enrich', { name: 'enrich', op, csv }))
  // Elastic 版回 `index`（ES 索引名）；这里是 KV collection 名，字段名沿用让页面文案不改。
  return { indexed: asNum(c.indexed), index: String(c.collection ?? '') }
}

export const enrichmentUploadAssets = (csv: string) => importCsv('import_assets', csv)
export const enrichmentUploadIdentities = (csv: string) => importCsv('import_identities', csv)
