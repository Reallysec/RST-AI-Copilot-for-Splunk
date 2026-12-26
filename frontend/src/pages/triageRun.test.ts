// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it, vi } from 'vitest'

import {
  archiveToResult, archiveWindow, canWriteBack, esIdIndex, indexFromAlertIds, isEsCluster, onSameRun, parseTriageSearch, planWriteBack,
  esStatePartLabel, savedRunHead, writeBackNote, savedRunProvenance, sendWriteBack, summarizeEsStates,
} from '@/pages/triageRun'
import type { NotableState } from '@/lib/api'
import { getLang, interpolate, setLang } from '@/lib/i18n'
import { triageCopy, type TriageKey } from '@/locales/triage'

describe('savedRunProvenance', () => {
  it('survives the saved-run JSON round trip: absent, unknown (null) and known SPL stay distinct', () => {
    const roundTrip = (v: string | null | undefined) =>
      (JSON.parse(JSON.stringify({ id: '1', ...savedRunProvenance(v) })) as { result_spl?: string | null }).result_spl
    expect(roundTrip(undefined)).toBeUndefined()
    expect(roundTrip(null)).toBeNull()
    expect(roundTrip('index=wp | table user')).toBe('index=wp | table user')
  })
})

const N1 = 'ec22b3f4-69c8-4bfc-989d-75c3a27610ab@@notable@@time1792061793'
const N2 = 'b8a613f7-0579-4f05-878c-358a22820b98@@notable@@d41d8cd98f00b204e9800998ecf8427e'

describe('a re-opened triage run', () => {
  it('reads the index off ES notable ids and nothing else', () => {
    expect(esIdIndex(N1)).toBe('notable')
    expect(esIdIndex('0:58@1700000000.000')).toBeNull()
    expect(esIdIndex('plain-id')).toBeNull()
    expect(indexFromAlertIds(['0:58@1', N2])).toBe('notable')
    expect(indexFromAlertIds(['0:58@1'])).toBeNull()
  })

  it('only clusters of ES notables can be written back', () => {
    expect(isEsCluster({ alert_ids: [N1] })).toBe(true)
    expect(isEsCluster({ alert_ids: ['0:58@1700000000', 'x'] })).toBe(false)
    expect(isEsCluster({ alert_ids: [] })).toBe(false)
    expect(canWriteBack({ alert_ids: ['0:58@1700000000'] }, false)).toBe(false)
  })

  it('a notable_update test stub keeps taking any id format', () => {
    expect(canWriteBack({ alert_ids: ['0:58@1700000000'] }, true)).toBe(true)
    expect(canWriteBack({ alert_ids: [N1] }, true)).toBe(true)
    expect(canWriteBack({ alert_ids: [] }, true)).toBe(false)
  })

  it('turns an archived triage payload into a result keyed by the record id', () => {
    const r = archiveToResult({ total_clusters: 3, clusters: [
      { cluster_id: 'c1', count: 4, alert_ids: [N1] },
      { cluster_id: 'c2', count: 2, alert_ids: [], rated: false },
    ] }, 'rec-9')
    expect(r).toMatchObject({ run_id: 'rec-9', total_alerts: 6, total_clusters: 3, scored_clusters: 1, truncated: false })
    expect(r.clusters.map((c) => c.cluster_id)).toEqual(['c1', 'c2'])
    expect(archiveToResult({}, 'x')).toMatchObject({ total_alerts: 0, total_clusters: 0, clusters: [] })
  })

  it('restores the window an archived run pulled with; older records keep the form value', () => {
    expect(archiveWindow({ clusters: [], window_minutes: 7200 })).toBe(7200)
    expect(archiveWindow({ clusters: [] })).toBeNull()
    expect(archiveWindow({ window_minutes: 0 })).toBeNull()
    expect(archiveWindow({ window_minutes: 99999 })).toBeNull()
    expect(archiveWindow({ window_minutes: '60' })).toBe(60)
  })

  it('summarizes what ES has for a cluster now', () => {
    const st = (id: string, label: string, end: boolean, dispo = ''): NotableState =>
      ({ event_id: id, status: '', status_label: label, status_end: end, disposition: '', disposition_label: dispo })
    const N3 = 'c3@@notable@@time3'
    const byId = { [N1]: st(N1, 'Closed', true, 'False Positive - Incorrect Analytic Logic'), [N2]: st(N2, 'New', false), [N3]: st(N3, 'New', false) }
    expect(summarizeEsStates([N1, N2, N3, 'missing@@notable@@time4', '0:58@1'], byId)).toMatchObject({
      parts: [
        { label: 'New', end: false, n: 2 },
        { label: 'Closed · False Positive - Incorrect Analytic Logic', end: true, n: 1 },
      ],
      missing: 1,
    })
    expect(summarizeEsStates(['0:58@1'], byId)).toBeNull()
  })

  it('shows ES default statuses and dispositions in the UI language, renamed ones as ES has them', () => {
    const st = (status: string, status_label: string, disposition: string, disposition_label: string): NotableState =>
      ({ event_id: N1, status, status_label, status_end: status === '5', disposition, disposition_label })
    const part = (s: NotableState) => summarizeEsStates([N1], { [N1]: s })!.parts[0]
    const fp = part(st('5', 'Closed', 'disposition:3', 'False Positive - Incorrect Analytic Logic'))
    const renamed = part(st('7', 'Awaiting Customer', 'disposition:3', 'FP (rule bug)'))
    const bare = part(st('1', 'New', '', ''))
    const prev = getLang()
    setLang('zh')
    expect(esStatePartLabel(fp)).toBe('已关闭 · 误报 - 分析逻辑有误')
    expect(esStatePartLabel(renamed)).toBe('Awaiting Customer · FP (rule bug)')
    expect(esStatePartLabel(part(st('2', 'Triage', '', '')))).toBe('Triage')
    expect(esStatePartLabel(part(st('2', 'In Progress', '', '')))).toBe('处理中')
    expect(esStatePartLabel(bare)).toBe('新建')
    setLang('en')
    expect(esStatePartLabel(fp)).toBe('Closed · False Positive - Incorrect Analytic Logic')
    expect(esStatePartLabel(part(st('1', 'New', 'disposition:6', 'Undetermined')))).toBe('New · Undetermined')
    setLang(prev)
  })
})

describe('planWriteBack', () => {
  const N3 = 'c3@@notable@@time3'
  const cl = (id: string, ids: string[]) => ({ cluster_id: id, alert_ids: ids }) as unknown as Parameters<typeof planWriteBack>[0][number]

  it('never writes an open cluster back (a pre-2.0.18 archive opens with every cluster open)', () => {
    const p = planWriteBack([cl('c1', [N1]), cl('c2', [N2])], () => 'open', { loaded: true, stub: false })
    expect(p).toEqual({ groups: [], open: 2, notEs: 0 })
  })

  it('sends nothing while the run\u2019s dispositions are still loading', () => {
    const p = planWriteBack([cl('c1', [N1])], () => 'fp', { loaded: false, stub: false })
    expect(p.waiting).toBe(true)
    expect(p.groups).toEqual([])
  })

  it('groups by target status and keeps ES ids only', () => {
    const st: Record<string, 'fp' | 'escalated' | 'open'> = { c1: 'fp', c2: 'escalated', c3: 'escalated', c4: 'fp' }
    const p = planWriteBack(
      [cl('c1', [N1, '0:58@1']), cl('c2', [N2]), cl('c3', [N3]), cl('c4', ['0:58@2'])],
      (id) => st[id] ?? 'open',
      { loaded: true, stub: false },
    )
    expect(p.groups).toEqual([
      { status: 'closed', ids: [N1], comment: 'False positive (Copilot triage)', disposition: 'disposition:3' },
      { status: 'in_progress', ids: [N2, N3], comment: undefined, disposition: undefined },
    ])
    expect(p).toMatchObject({ open: 0, notEs: 1 })
  })

  it('a test stub takes any id format', () => {
    const p = planWriteBack([cl('c1', ['0:58@1'])], () => 'handled', { loaded: true, stub: true })
    expect(p.groups).toEqual([{ status: 'resolved', ids: ['0:58@1'], comment: undefined, disposition: undefined }])
  })
})

describe('run guards and URL', () => {
  it('drops an async result that lands after the page moved to another run', () => {
    let shown: string | null = 'run-a'
    const got: string[] = []
    const apply = onSameRun<string>(() => shown, 'run-a', (v) => got.push(v))
    apply('first')
    shown = 'run-b'
    apply('late')
    expect(got).toEqual(['first'])
  })

  it('?run= wins over ?archive=', () => {
    expect(parseTriageSearch({ run: '17', archive: 'rec' })).toEqual({ run: '17' })
    expect(parseTriageSearch({ archive: 'rec' })).toEqual({ archive: 'rec' })
    expect(parseTriageSearch({ run: '', archive: 5 })).toEqual({})
  })
})

describe('savedRunHead', () => {
  const now = '2026-10-18T00:00:00Z'
  it('a first save', () => {
    expect(savedRunHead(null, 'r1', 'note', now)).toEqual({ id: 'r1', created_at: now, note: 'note', run_key: 'r1' })
  })
  it('saving the same run again keeps the first time and, given no note, the old note', () => {
    const prev = { id: 'r1', created_at: '2026-10-01T00:00:00Z', note: 'kept', run_key: 'r1' }
    expect(savedRunHead(prev, 'r1', '', now)).toEqual({ ...prev })
    expect(savedRunHead(prev, 'r1', 'new', now).note).toBe('new')
  })
  it('a re-saved pre-2.0.18 save stays on its bare-key statistics', () => {
    const legacy = { id: '1700000000000', created_at: '2026-09-01T00:00:00Z', note: 'old' }
    expect(savedRunHead(legacy, legacy.id, '', now)).toMatchObject({ legacy_keys: true, run_key: legacy.id, note: 'old' })
    expect(savedRunHead({ ...legacy, run_key: legacy.id, legacy_keys: true }, legacy.id, '', now).legacy_keys).toBe(true)
  })
})

describe('sendWriteBack', () => {
  const g = { status: 'in_progress' as const, ids: ['a@@notable@@time1', 'b@@notable@@time2'] }
  const backend = (ended: string[]) => vi.fn(async (req: { event_ids: string[]; allow_reopen?: boolean }) => {
    const held = req.allow_reopen ? [] : req.event_ids.filter((id) => ended.includes(id))
    return { count: req.event_ids.length - held.length, unchanged: 0, invalid: 0, reopen_ids: held }
  })
  const fresh = () => ({ n: 0, same: 0, invalid: 0, declined: 0 })

  it('the first send never carries allow_reopen; only the ids held back are confirmed and re-sent', async () => {
    // A is visibly Closed on the page; B's state read timed out but B is Closed too:
    // the backend holds back both, and the confirm counts both.
    const update = backend(['a@@notable@@time1', 'b@@notable@@time2'])
    const confirm = vi.fn(() => true)
    const plan = { status: 'in_progress' as const, ids: ['a@@notable@@time1', 'b@@notable@@time2', 'c@@notable@@time3'] }
    const p = await sendWriteBack([plan], update, confirm, fresh())
    expect(update.mock.calls[0][0]).not.toHaveProperty('allow_reopen')
    expect(confirm).toHaveBeenCalledWith(2)
    expect(update.mock.calls[1][0]).toMatchObject({ event_ids: ['a@@notable@@time1', 'b@@notable@@time2'], allow_reopen: true })
    expect(update).toHaveBeenCalledTimes(2)
    expect(p).toEqual({ n: 3, same: 0, invalid: 0, declined: 0 })
  })

  it('declining leaves the ended notables as they are', async () => {
    const update = backend(['a@@notable@@time1'])
    const p = await sendWriteBack([g], update, () => false, fresh())
    expect(update).toHaveBeenCalledTimes(1)
    expect(p).toMatchObject({ n: 1, declined: 1 })
  })

  it('nothing held back, nothing asked', async () => {
    const update = backend([])
    const confirm = vi.fn(() => true)
    const p = await sendWriteBack([g], update, confirm, fresh())
    expect(confirm).not.toHaveBeenCalled()
    expect(update).toHaveBeenCalledTimes(1)
    expect(p.n).toBe(2)
  })
})

describe('writeBackNote', () => {
  const t = (k: TriageKey, v?: Record<string, string | number>) => interpolate(triageCopy.en[k] ?? '', v)
  const p = (n: number, same = 0, invalid = 0, declined = 0) => ({ n, same, invalid, declined })
  const skipped = ['2 clusters have no disposition yet and were not written back']

  it('a clean run leads with what it wrote', () => {
    expect(writeBackNote(t, p(1), [])).toBe('Wrote the disposition of 1 notable back to ES')
    expect(writeBackNote(t, p(0), [])).toBe('Wrote the disposition of 0 notables back to ES')
    expect(writeBackNote(t, p(3), skipped)).toBe(`Wrote the disposition of 3 notables back to ES; ${skipped[0]}`)
  })

  it('no "wrote 0" lead-in when the only news is unchanged, held back or skipped', () => {
    expect(writeBackNote(t, p(0, 1), [])).toBe('1 already had this disposition in ES and was left as is')
    expect(writeBackNote(t, p(0, 0, 0, 1), [])).toBe('1 is resolved or closed in ES and was left as it is')
    expect(writeBackNote(t, p(0), skipped)).toBe(skipped[0])
  })

  it('on a failure keeps everything learned so far, the error leads otherwise', () => {
    expect(writeBackNote(t, p(0), [], true)).toBe('')
    expect(writeBackNote(t, p(0), skipped, true)).toBe(skipped[0])
    expect(writeBackNote(t, p(0, 0, 2), [], true)).toBe('2 were not ES notable IDs and were not sent to ES')
    expect(writeBackNote(t, p(4), [], true)).toBe('Wrote the disposition of 4 notables back to ES')
  })
})
