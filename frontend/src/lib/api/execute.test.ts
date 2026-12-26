// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { detectKind, toExecuteResponse } from './execute'

describe('toExecuteResponse', () => {
  it('events: rows with _raw become hits, internal fields kept in _source', () => {
    const r = toExecuteResponse([{ _time: '2026-09-16', _raw: 'x', host: 'h', _cd: '1:2' }])
    expect(r.kind).toBe('events')
    expect(r.hits?.hits?.[0]._id).toBe('1:2')
    expect(r.hits?.total).toEqual({ value: 1, relation: 'eq' })
  })
  it('stats: SPL with | stats is an aggregation table with the given column order', () => {
    const r = toExecuteResponse([{ count: '3', sourcetype: 'a' }], { spl: 'index=x | stats count by sourcetype', fields: ['sourcetype', 'count'], capped: true })
    expect(r.kind).toBe('stats')
    expect(r.fields).toEqual(['sourcetype', 'count'])
    expect((r.hits?.total as { relation: string }).relation).toBe('gte')
  })
  it('detectKind: a group-producing command makes a stats table; streamstats / eventstats / table keep rows', () => {
    expect(detectKind([], 'index=x | stats count by user | table user count')).toBe('stats')
    expect(detectKind([], '| tstats count where index=x by host')).toBe('stats')
    expect(detectKind([], '| makeresults count=2 | streamstats count AS n | eval user="u".n | table n user')).toBe('events')
    expect(detectKind([], 'index=x | eventstats count by user | sort - count | fields user count')).toBe('events')
    expect(detectKind([], 'index=x [search index=y | stats count by user | fields user] | table user')).toBe('events')
  })
  it('detectKind: pivots and summary-index stats are tables; untable turns them back into rows', () => {
    for (const spl of [
      'index=x | stats count by _time user | xyseries _time user count',
      'index=x | stats count by user | transpose',
      'index=x | sitop user',
      'index=x | sirare user',
      'index=x | sichart count by user',
      'index=x | sitimechart count by user',
      'index=x | sistats count by user',
    ]) expect(detectKind([], spl), spl).toBe('stats')
    expect(detectKind([], 'index=x | timechart count by user | untable _time user count')).toBe('events')
    expect(detectKind([], 'index=x | untable _time f v | stats count by f')).toBe('stats')
  })
  it('detectKind falls back on _raw presence', () => {
    expect(detectKind([{ a: 1 }])).toBe('stats')
    expect(detectKind([{ _raw: 'x' }])).toBe('events')
  })
})
