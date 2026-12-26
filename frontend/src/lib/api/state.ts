// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 每用户键值状态（偏好、会话历史索引、分诊处置、常用查询…）。Elastic 版走
 * `/api/state/{kind}/{key}`；本仓是 `copilot_state` handler（KV collection
 * `copilot_state`，按 Splunk 用户名隔离），形状照 Elastic 版定死，调用方不用改。
 *
 * localStorage 是兜底：handler 不通（容器没装新 restmap、离线）时读写本机那份，
 * 调用方自己按 syncHealth 标「未同步」。写成功时顺手镜像到本机，这样同一台机器
 * 上离线也有最后一次的值；读时服务端优先。
 */
import { asBool, getJson, parseJson, postForm, readEntry } from './core'

const PREFIX = 'rst.state.'

function localKey(kind: string, key: string): string {
  return PREFIX + kind + '.' + key
}

function localGet<T>(kind: string, key: string): T | null {
  try {
    const raw = localStorage.getItem(localKey(kind, key))
    return raw ? (JSON.parse(raw) as T) : null
  } catch {
    return null
  }
}

function localPut(kind: string, key: string, value: unknown): void {
  try {
    localStorage.setItem(localKey(kind, key), JSON.stringify(value))
  } catch {
    /* quota / private mode */
  }
}

function localDelete(kind: string, key: string): void {
  try {
    localStorage.removeItem(localKey(kind, key))
  } catch {
    /* ignore */
  }
}

function localList<T>(kind: string): Array<{ key: string; value: T; updated_at: string | null; updated_by: string | null }> {
  const items: Array<{ key: string; value: T; updated_at: string | null; updated_by: string | null }> = []
  try {
    const p = PREFIX + kind + '.'
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i)
      if (!k || !k.startsWith(p)) continue
      items.push({ key: k.slice(p.length), value: JSON.parse(localStorage.getItem(k) ?? 'null') as T, updated_at: null, updated_by: null })
    }
  } catch {
    /* ignore */
  }
  return items
}

export async function stateGet<T = unknown>(kind: string, key: string): Promise<{ key: string; value: T | null }> {
  try {
    const c = readEntry(await getJson('copilot_state', { op: 'get', kind, key }))
    const value = parseJson<T>(c.value)
    if (value != null) localPut(kind, key, value)
    return { key, value }
  } catch {
    return { key, value: localGet<T>(kind, key) }
  }
}

/** `scope` tags the row so `stateList(kind, scope)` can fetch just that group (one triage run's marks). */
export async function statePut(kind: string, key: string, value: unknown, scope?: string): Promise<{ ok: boolean }> {
  localPut(kind, key, value)
  const c = readEntry(await postForm('copilot_state', { op: 'put', kind, key, value: JSON.stringify(value), ...(scope ? { scope } : {}) }))
  return { ok: asBool(c.ok) }
}

export async function stateDelete(kind: string, key: string): Promise<{ ok: boolean }> {
  localDelete(kind, key)
  const c = readEntry(await postForm('copilot_state', { op: 'delete', kind, key }))
  return { ok: asBool(c.ok) }
}

export async function stateList<T = unknown>(
  kind: string,
  /** Only rows put with this scope; their keys start with `<scope>:`. */
  scope?: string,
): Promise<{ items: Array<{ key: string; value: T; updated_at: string | null; updated_by: string | null }> }> {
  try {
    const c = readEntry(await getJson('copilot_state', { op: 'list', kind, ...(scope ? { scope } : {}) }))
    const items = parseJson<Array<{ key: string; value: T; updated_at: string | null; updated_by: string | null }>>(c.items) ?? []
    return { items }
  } catch {
    const items = localList<T>(kind)
    return { items: scope ? items.filter((it) => it.key.startsWith(scope + ':')) : items }
  }
}
