// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 处置手册 / 知识库（copilot_kb handler → KV `copilot_kb` + 可选向量）。函数名与
 * 响应类型照 Elastic 版 api.ts 的 kbUpload / kbDocuments / kbSearch / kbDelete。
 * Elastic 版的 upload 也是 JSON 文本（title + content），不是文件 —— 这里同样。
 */
import { asBool, asNum, getJson, parseJson, postForm, readEntry } from './core'

export interface KbDoc {
  doc_id: string | null
  title: string | null
  chunk_count: number
  first_indexed_at: string | null
  metadata: Record<string, unknown>
}

export interface KbHit {
  doc_id: string | null
  chunk_id: string | null
  title: string | null
  content: string | null
  score: number | null
}

interface RawDoc {
  doc_id: string
  title: string
  chunks: number
  ts: number
  meta?: Record<string, unknown>
}
interface RawHit {
  title: string
  text: string
  score: number
  doc_id?: string | null
  chunk_id?: number | string | null
}

export async function kbUpload(req: {
  title: string
  content: string
  metadata?: Record<string, unknown>
}): Promise<{ doc_id: string; chunk_count: number; total_chars: number }> {
  const fields: Record<string, string> = { name: 'kb', op: 'add', title: req.title, text: req.content }
  if (req.metadata) fields.metadata = JSON.stringify(req.metadata)
  const c = readEntry(await postForm('copilot_kb', fields))
  return { doc_id: String(c.doc_id ?? ''), chunk_count: asNum(c.chunks), total_chars: asNum(c.total_chars) }
}

export const KB_SYNC_KINDS = ['savedsearches', 'lookups', 'macros', 'datamodels', 'dashboards', 'eventtypes'] as const
export type KbSyncKind = (typeof KB_SYNC_KINDS)[number]
export const KB_OBJECT_SOURCE = 'splunk_object'
/** 对话里随口纠错、确认后落库的条目（copilot_corrections）。 */
export const KB_CORRECTION_SOURCE = 'correction'

export interface KbSyncStatus {
  last_ts: number | null
  counts: Partial<Record<'added' | 'updated' | 'unchanged' | 'removed', number>>
  scheduled: boolean
  interval_hours: number
}

export interface KbSyncResult {
  added: number
  updated: number
  unchanged: number
  removed: number
  elapsed_ms: number
}

function toSyncStatus(raw: unknown): KbSyncStatus {
  const r = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>
  return {
    last_ts: typeof r.last_ts === 'number' ? r.last_ts : null,
    counts: (r.counts && typeof r.counts === 'object' ? r.counts : {}) as KbSyncStatus['counts'],
    scheduled: r.scheduled === true,
    interval_hours: asNum(r.interval_hours) || 24,
  }
}

function toDoc(d: RawDoc): KbDoc {
  return {
    doc_id: d.doc_id,
    title: d.title || null,
    chunk_count: asNum(d.chunks),
    first_indexed_at: d.ts ? new Date(d.ts * 1000).toISOString() : null,
    metadata: d.meta ?? {},
  }
}

/** Library + last Splunk-object sync state in one GET. */
export async function kbDocumentsWithSync(): Promise<{ docs: KbDoc[]; sync: KbSyncStatus }> {
  const c = readEntry(await getJson('copilot_kb'))
  return {
    docs: (parseJson<RawDoc[]>(c.docs) ?? []).map(toDoc),
    sync: toSyncStatus(parseJson<unknown>(c.sync)),
  }
}

/** Read this instance's own objects into the KB (admin). */
export async function kbSyncObjects(kinds: KbSyncKind[]): Promise<KbSyncResult> {
  const c = readEntry(await postForm('copilot_kb', { name: 'kb', op: 'sync_objects', kinds: kinds.join(',') }))
  return {
    added: asNum(c.added),
    updated: asNum(c.updated),
    unchanged: asNum(c.unchanged),
    removed: asNum(c.removed),
    elapsed_ms: asNum(c.elapsed_ms),
  }
}

export async function kbClearObjects(): Promise<{ cleared: boolean }> {
  const c = readEntry(await postForm('copilot_kb', { name: 'kb', op: 'clear_objects' }))
  return { cleared: asBool(c.cleared) }
}

export async function kbDocuments(): Promise<KbDoc[]> {
  const c = readEntry(await getJson('copilot_kb'))
  return (parseJson<RawDoc[]>(c.docs) ?? []).map(toDoc)
}

export async function kbSearch(req: { query: string; top_k?: number }): Promise<KbHit[]> {
  const c = readEntry(
    await postForm('copilot_kb', { name: 'kb', op: 'search', query: req.query, k: String(req.top_k ?? 5) }),
  )
  const hits = parseJson<RawHit[]>(c.hits) ?? []
  return hits.map((h) => ({
    doc_id: h.doc_id ?? null,
    chunk_id: h.chunk_id === null || h.chunk_id === undefined ? null : String(h.chunk_id),
    title: h.title || null,
    content: h.text ?? null,
    score: typeof h.score === 'number' ? h.score : null,
  }))
}

export async function kbDelete(docId: string): Promise<{ deleted: number }> {
  const c = readEntry(await postForm('copilot_kb', { name: 'kb', op: 'delete', doc_id: docId }))
  return { deleted: asBool(c.deleted) ? 1 : 0 }
}

// ── solutions library（解法库页签，数据在 copilot_nl2spl op=solutions） ───────

export interface Solution {
  key: string
  question: string
  index: string
  sourcetype: string
  spl: string
  confidence: string
  hits: number
  user: string
  created_at: number | null
  last_used: number | null
  use_count: number
  enabled: boolean
  reject_reason: string
}

interface RawSolution extends Partial<Omit<Solution, 'enabled'>> {
  enabled?: boolean
}

export async function solutionsList(): Promise<Solution[]> {
  const c = readEntry(await getJson('copilot_nl2spl', { op: 'solutions' }))
  return (parseJson<RawSolution[]>(c.solutions) ?? []).map((r) => ({
    key: String(r.key ?? ''),
    question: String(r.question ?? ''),
    index: String(r.index ?? ''),
    sourcetype: String(r.sourcetype ?? ''),
    spl: String(r.spl ?? ''),
    confidence: String(r.confidence ?? ''),
    hits: asNum(r.hits),
    user: String(r.user ?? ''),
    created_at: typeof r.created_at === 'number' ? r.created_at : null,
    last_used: typeof r.last_used === 'number' && r.last_used > 0 ? r.last_used : null,
    use_count: asNum(r.use_count),
    enabled: r.enabled !== false,
    reject_reason: String(r.reject_reason ?? ''),
  }))
}

export async function solutionToggle(key: string, enabled: boolean): Promise<{ ok: boolean }> {
  const c = readEntry(
    await postForm('copilot_nl2spl', { name: 'solution', op: 'solution_toggle', key, enabled: enabled ? '1' : '0' }),
  )
  return { ok: asBool(c.ok) }
}

export async function solutionDelete(key: string): Promise<{ ok: boolean }> {
  const c = readEntry(await postForm('copilot_nl2spl', { name: 'solution', op: 'solution_delete', key }))
  return { ok: asBool(c.ok) }
}
