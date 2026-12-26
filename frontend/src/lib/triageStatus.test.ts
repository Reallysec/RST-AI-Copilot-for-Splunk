// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { beforeEach, describe, expect, it, vi } from 'vitest'

/* An in-memory copilot_state (kind triage_status) that honours `scope` like the handler. */
const server = new Map<string, { kind: string; value: string; scope?: string }>()
vi.mock('@/lib/api', () => ({
  api: {
    stateList: vi.fn(async (kind: string, scope?: string) => ({
      items: [...server.entries()]
        .filter(([, d]) => d.kind === kind && (!scope || d.scope === scope))
        .map(([key, d]) => ({ key, value: d.value, updated_at: '2026-10-17T00:00:00Z', updated_by: 'u' })),
    })),
    statePut: vi.fn(async (kind: string, key: string, value: string, scope?: string) => {
      server.set(key, { kind, value, scope })
      return { ok: true }
    }),
    stateDelete: vi.fn(async (_kind: string, key: string) => {
      server.delete(key)
      return { ok: true }
    }),
  },
}))

const mem = new Map<string, string>()
vi.stubGlobal('localStorage', {
  getItem: (k: string) => mem.get(k) ?? null,
  setItem: (k: string, v: string) => void mem.set(k, v),
  removeItem: (k: string) => void mem.delete(k),
})

const { getStatusLocal, loadStatuses, runScope, saveStatus } = await import('./triageStatus')

beforeEach(() => {
  server.clear()
  mem.clear()
})

describe('triage dispositions are kept per run', () => {
  it('a new run with the same cluster id inherits nothing from the previous run', async () => {
    const en = runScope('run-en'), zh = runScope('run-zh')
    expect(await saveStatus('c2', 'fp', en)).toBe(true)
    expect(server.get('run:run-en:c2')).toEqual({ kind: 'triage_run_status', value: 'fp', scope: 'run:run-en' })
    expect(getStatusLocal('c2', zh)).toBe('open')
    expect(await loadStatuses(zh)).toEqual({})
    expect(await loadStatuses(en)).toEqual({ c2: 'fp' })
  })

  it('reopening a run loads its marks from the server, even with an empty local cache', async () => {
    const run = runScope('abc')
    await saveStatus('c1', 'handled', run)
    await saveStatus('c4', 'escalated', run)
    await saveStatus('c1', 'fp', runScope('other'))
    mem.clear()
    expect(await loadStatuses(run)).toEqual({ c1: 'handled', c4: 'escalated' })
    expect(getStatusLocal('c4', run)).toBe('escalated')
  })

  it('legacy bare cluster-id keys never apply to a run', async () => {
    server.set('c2', { kind: 'triage_status', value: 'fp' })
    mem.set('rst.triageStatus', JSON.stringify({ c2: { status: 'fp', updatedAt: 1 } }))
    const run = runScope('new')
    expect(getStatusLocal('c2', run)).toBe('open')
    expect(await loadStatuses(run)).toEqual({})
  })

  it('a scoped load leaves unscoped keys (investigation subjects) alone, and vice versa', async () => {
    await saveStatus('inv:notable:host:h1', 'handled')
    await saveStatus('c1', 'fp', runScope('r1'))
    expect(await loadStatuses(runScope('r1'))).toEqual({ c1: 'fp' })
    expect(getStatusLocal('inv:notable:host:h1')).toBe('handled')
    const unscoped = await loadStatuses()
    expect(unscoped['inv:notable:host:h1']).toBe('handled')
    expect(Object.keys(unscoped).some((k) => k.startsWith('run:'))).toBe(false)
    expect(getStatusLocal('c1', runScope('r1'))).toBe('fp')
  })
})

describe('per-run marks stay out of the unscoped list', () => {
  it('are stored under their own kind, so investigation marks are never crowded out', async () => {
    for (let i = 0; i < 20; i++) await saveStatus(`c${i}`, 'fp', runScope(`r${i}`))
    await saveStatus('inv:notable:host:h1', 'handled')
    const kinds = new Set([...server.values()].filter((d) => d.scope).map((d) => d.kind))
    expect(kinds).toEqual(new Set(['triage_run_status']))
    expect([...server.values()].filter((d) => d.kind === 'triage_status')).toHaveLength(1)
    expect((await loadStatuses())['inv:notable:host:h1']).toBe('handled')
  })

  it('other runs’ cached marks age out of the local cache after 30 days, pending ones never', async () => {
    const old = Date.now() - 31 * 86400 * 1000
    mem.set('rst.triageStatus', JSON.stringify({
      'run:old:c1': { status: 'fp', updatedAt: old },
      'run:old:c2': { status: 'fp', updatedAt: old, pending: true },
      'run:recent:c1': { status: 'handled', updatedAt: Date.now() },
      'inv:x': { status: 'handled', updatedAt: old },
    }))
    await loadStatuses(runScope('now'))
    expect(Object.keys(JSON.parse(mem.get('rst.triageStatus') ?? '{}')).sort())
      .toEqual(['inv:x', 'run:old:c2', 'run:recent:c1'])
  })
})
