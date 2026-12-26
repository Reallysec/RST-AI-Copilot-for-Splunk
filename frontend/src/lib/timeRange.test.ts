// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it, vi } from 'vitest'

vi.mock('@/lib/api', () => ({ api: {} }))
vi.mock('@/components/IndexCombobox', () => ({ ALL_INDEXES: '*' }))

import type { ExecuteResponse } from './api'
import {
  buildRangeDsl,
  dataReachesIntoFuture,
  extractQueryStart,
  isWindowAfterData,
  parseRanges,
  resolveDateMath,
} from './timeRange'

const NOW = Date.parse('2026-09-16T12:00:00Z')
const H = 3_600_000

describe('resolveDateMath (Splunk time modifiers)', () => {
  it('resolves relative modifiers, snap-to, now and epochs', () => {
    expect(resolveDateMath('-30d', NOW)).toBe(NOW - 30 * 24 * H)
    expect(resolveDateMath('-1h@h', NOW)).toBe(NOW - H)
    expect(resolveDateMath('@d', NOW)).toBe(NOW)
    expect(resolveDateMath('now', NOW)).toBe(NOW)
    expect(resolveDateMath('1700000000', NOW)).toBe(1_700_000_000_000)
    expect(resolveDateMath('"2026-09-01T00:00:00Z"', NOW)).toBe(Date.parse('2026-09-01T00:00:00Z'))
  })
  it('refuses to guess', () => {
    expect(resolveDateMath('-3fortnights', NOW)).toBeNull()
    expect(resolveDateMath('yesterday', NOW)).toBeNull()
  })
})

describe('extractQueryStart / staleness', () => {
  it('reads earliest= out of the search', () => {
    expect(extractQueryStart({ spl: 'index=os earliest=-30d "Failed" | stats count' }, NOW)).toBe(NOW - 30 * 24 * H)
    expect(extractQueryStart({ spl: 'index=os | stats count' }, NOW)).toBeNull()
  })
  it('only calls a window stale when it starts after the data ends', () => {
    const range = { lo: NOW - 90 * 24 * H, hi: NOW - 40 * 24 * H }
    expect(isWindowAfterData(NOW - 30 * 24 * H, range)).toBe(true)
    expect(isWindowAfterData(NOW - 60 * 24 * H, range)).toBe(false)
    expect(dataReachesIntoFuture({ lo: 0, hi: NOW + 8 * H }, NOW)).toBe(true)
  })
})

describe('range probe', () => {
  it('asks tstats for min/max per index and reads seconds back as millis', () => {
    expect(buildRangeDsl('*')).toEqual({ spl: '| tstats min(_time) as lo max(_time) as hi where index=* by index' })
    const r = { hits: { hits: [{ _source: { index: 'os', lo: '1700000000', hi: '1700003600' } }] } } as ExecuteResponse
    expect(parseRanges(r)).toEqual({ os: { lo: 1_700_000_000_000, hi: 1_700_003_600_000 } })
  })
})
