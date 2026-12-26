// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it, vi } from 'vitest'
import { alertSearchLink, dispoToNotable, notableStates, notableUpdate, type RealtimeAlert } from './alerts'
import { getJson, postForm } from './core'

vi.mock('./core', async (orig) => ({
  ...(await orig<typeof import('./core')>()),
  postForm: vi.fn(async () => ({ entry: [{ content: { ok: 'true', count: '1', unchanged: '2' } }] })),
  getJson: vi.fn(),
}))

describe('notableUpdate', () => {
  it('asks the backend to skip notables ES already has in that state, and reports them', async () => {
    const r = await notableUpdate({ event_ids: ['a'], status: 'closed', comment: 'c', skip_unchanged: true })
    expect(vi.mocked(postForm).mock.calls[0][1]).toMatchObject({ op: 'notable_update', skip_unchanged: '1' })
    expect(r).toEqual({ ok: true, count: 1, unchanged: 2, invalid: 0, reopen_ids: [] })
  })
  it('sends no skip_unchanged unless asked (the investigation dialog writes a fresh comment)', async () => {
    await notableUpdate({ event_ids: ['a'], status: 'closed', comment: 'c' })
    expect(vi.mocked(postForm).mock.calls[1][1]).not.toHaveProperty('skip_unchanged')
  })
})

describe('dispoToNotable', () => {
  it('maps the four Copilot dispositions onto ES statuses', () => {
    expect(dispoToNotable('handled').status).toBe('resolved')
    expect(dispoToNotable('fp')).toEqual({ status: 'closed', comment: 'False positive (Copilot triage)', disposition: 'disposition:3' })
    expect(dispoToNotable('escalated').status).toBe('in_progress')
    expect(dispoToNotable('open').status).toBe('new')
  })
})

describe('alertSearchLink', () => {
  vi.stubGlobal('window', { location: { pathname: '/en-US/app/x' } })
  const link = (alert_id: string) =>
    decodeURIComponent(alertSearchLink({ alert_id, source_index: 'notable' } as RealtimeAlert).search_url)
  it('matches ES 8 ids after computing them, narrowing by the @@time suffix', () => {
    const s = link('u1@@notable@@time1762739877')
    expect(s).toContain('earliest=1762739876 latest=1762739879')
    expect(s).toContain('replace(_bkt, ".*~(.+)", "\\1")')
    expect(s).toContain('| where alert_id="u1@@notable@@time1762739877"')
  })
  it('keeps the legacy _cd@time form', () => {
    expect(link('12:34@1700000000')).toContain('| where _cd="12:34"')
  })
})

describe('esStatusLabel', () => {
  it('translates the five ES defaults and keeps a custom status label as ES gave it', async () => {
    const { esStatusLabel, dialogsCopy } = await import('@/locales/dialogs')
    expect([dialogsCopy.zh.esStatusClosed, dialogsCopy.en.esStatusClosed]).toContain(esStatusLabel('5', 'Closed'))
    expect(esStatusLabel('7', 'Awaiting Customer')).toBe('Awaiting Customer')
    expect(esStatusLabel('9', '')).toBe('9')
    // A default status renamed in ES keeps ES's name; the stock English label (any case) or none is ours.
    expect(esStatusLabel('2', 'Triage')).toBe('Triage')
    expect([dialogsCopy.zh.esStatusInProgress, dialogsCopy.en.esStatusInProgress]).toContain(esStatusLabel('2', 'In Progress'))
    expect([dialogsCopy.zh.esStatusNew, dialogsCopy.en.esStatusNew]).toContain(esStatusLabel('1', ''))
  })
})

describe('notableStates', () => {
  const reply = (es: boolean, ids: string[]) => ({ entry: [{ content: {
    es: String(es), states: JSON.stringify(ids.map((event_id) => ({ event_id, status: '5' }))) } }] })
  it('reads at most 100 ids per call', async () => {
    vi.mocked(getJson).mockReset().mockImplementation(async (_p, q) =>
      reply(true, JSON.parse(String((q as Record<string, string>).event_ids)) as string[]) as never)
    const ids = Array.from({ length: 150 }, (_, i) => `e${i}@@notable@@time${i}`)
    const out = await notableStates(ids)
    expect(vi.mocked(getJson).mock.calls.map((c) => (JSON.parse(String((c[1] as Record<string, string>).event_ids)) as string[]).length)).toEqual([100, 50])
    expect(out).toHaveLength(150)
  })
  it('without ES there are no states', async () => {
    vi.mocked(getJson).mockReset().mockResolvedValue(reply(false, []) as never)
    expect(await notableStates(['a@@notable@@time1'])).toEqual([])
  })
})

describe('notableUpdate from an archived run', () => {
  it('passes origin and analysis_id for the audit row', async () => {
    vi.mocked(postForm).mockClear()
    await notableUpdate({ event_ids: ['a'], status: 'closed', origin: 'archive', analysis_id: 'rec1' })
    expect(vi.mocked(postForm).mock.calls[0][1]).toMatchObject({ origin: 'archive', analysis_id: 'rec1' })
  })
})

describe('notableUpdate reopen guard', () => {
  it('sends allow_reopen only when asked and reads back what was held', async () => {
    vi.mocked(postForm).mockReset().mockResolvedValue({ entry: [{ content: {
      ok: 'true', count: '1', unchanged: '0', invalid: '1', reopen_ids: '["a@@notable@@time1"]' } }] } as never)
    const r = await notableUpdate({ event_ids: ['a@@notable@@time1', 'b@@notable@@time2', 'x'], status: 'in_progress' })
    expect(vi.mocked(postForm).mock.calls[0][1]).not.toHaveProperty('allow_reopen')
    expect(r).toMatchObject({ count: 1, invalid: 1, reopen_ids: ['a@@notable@@time1'] })
    await notableUpdate({ event_ids: ['a@@notable@@time1'], status: 'in_progress', allow_reopen: true })
    expect(vi.mocked(postForm).mock.calls[1][1]).toMatchObject({ allow_reopen: '1' })
  })
})
