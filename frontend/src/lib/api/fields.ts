// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 字段字典 / 范围选择的数据源：copilot_fields handler。
 * 三级：index → sourcetype → field。Elastic 版的 `/api/indices` 在这里就是 index 一级。
 */
import { cachedList, parseJson, postForm, readEntry } from './core'

export interface IndexRow {
  index: string
  count: number
}
export interface SourcetypeRow {
  sourcetype: string
  count: number
  last_time: string
}
export interface FieldRow {
  field: string
  count: number
  distinct_count: number
  samples: string[]
}

/** Elastic 版 `IndexEntry` 的形状（IndexCombobox 用），kind 多一档 sourcetype。 */
export interface IndexEntry {
  name: string
  kind: 'index' | 'sourcetype'
  /** kind=sourcetype 时是所属 index。 */
  parent?: string
  doc_count: number
  last_time?: string
}

function rows<T>(resp: unknown): T[] {
  return parseJson<T[]>(readEntry(resp).rows) ?? []
}

export function listIndexes(): Promise<IndexRow[]> {
  return cachedList('idx', async () => rows<IndexRow>(await postForm('copilot_fields', { name: 'fields' })))
}

export function listSourcetypes(index: string): Promise<SourcetypeRow[]> {
  return cachedList(`st:${index}`, async () =>
    rows<SourcetypeRow>(await postForm('copilot_fields', { name: 'fields', index })))
}

export function listFields(index: string, sourcetype: string): Promise<FieldRow[]> {
  return cachedList(`f:${index}:${sourcetype}`, async () =>
    rows<FieldRow>(await postForm('copilot_fields', { name: 'fields', index, sourcetype })))
}

/** Elastic 版 `api.indices()` 的等价物：index 一级，形状对齐 IndexEntry。 */
export async function indices(): Promise<{ indices: IndexEntry[] }> {
  const r = await listIndexes()
  return { indices: r.map((x) => ({ name: x.index, kind: 'index', doc_count: Number(x.count) || 0 })) }
}

export async function sourcetypesOf(index: string): Promise<IndexEntry[]> {
  const r = await listSourcetypes(index)
  return r.map((x) => ({ name: x.sourcetype, kind: 'sourcetype', parent: index, doc_count: Number(x.count) || 0, last_time: x.last_time }))
}
