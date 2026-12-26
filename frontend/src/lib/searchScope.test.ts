// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it, vi } from 'vitest'

vi.mock('@/lib/api', () => ({ api: {} }))
vi.mock('@/components/IndexCombobox', () => ({ ALL_INDEXES: '*' }))

import type { ExecuteResponse } from './api'
import { buildProbeDsl, buildScope, hitsDistribution, isMultiIndex, parseProbe, rescope } from './searchScope'

describe('scope', () => {
  it('is * with more than one non-internal index, else the lone index', () => {
    expect(buildScope([{ name: '_internal', doc_count: 9 }, { name: 'os', doc_count: 5 }, { name: 'web', doc_count: 3 }])).toBe('*')
    expect(buildScope([{ name: '_internal', doc_count: 9 }, { name: 'os', doc_count: 5 }])).toBe('os')
    expect(isMultiIndex('*')).toBe(true)
    expect(isMultiIndex('os')).toBe(false)
  })
  it('re-scopes the search terms and counts per index', () => {
    expect(rescope('index=os "Failed password" NOT index=web', '*')).toBe('index=* "Failed password"')
    expect(buildProbeDsl({ spl: 'index=os Failed | stats count by src' }, '*')).toEqual({ spl: 'index=* Failed | stats count by index' })
    const r = { hits: { hits: [{ _source: { index: 'os', count: '3' } }, { _source: { index: 'web', count: '0' } }] } } as ExecuteResponse
    expect(parseProbe(r)).toEqual([{ index: 'os', count: 3 }])
  })

  it('ranks the matching indexes by hits: the card shows only the first few', () => {
    const rows = [['a', '2'], ['b', '30'], ['c', '9']].map(([index, count]) => ({ _source: { index, count } }))
    expect(parseProbe({ hits: { hits: rows } } as never).map((x) => x.index)).toEqual(['b', 'c', 'a'])
  })
  it('counts the page by _index', () => {
    const r = { hits: { hits: [{ _index: 'os' }, { _index: 'os' }, { _index: 'web' }] } } as ExecuteResponse
    expect(hitsDistribution(r)).toEqual([{ index: 'os', count: 2 }, { index: 'web', count: 1 }])
  })
})
