// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import type { ExecuteResponse } from './api'
import { buildRelaxProbe, probeCount, relaxations, relaxedGen, splitTerms } from './relaxQuery'

describe('relaxedGen', () => {
  it('makes the relaxed query the turn SPL and keeps the rest of the generation', () => {
    const gen = { dsl: { spl: 'index=os host=db-prod-01 "OOM"' }, duration_ms: 900 }
    const q = { spl: 'index=os "OOM"' }
    expect(relaxedGen(gen, q)).toEqual({ dsl: q, duration_ms: 900 })
    expect(gen.dsl.spl).toBe('index=os host=db-prod-01 "OOM"')   // not mutated
    expect(relaxedGen(null, q)).toBeNull()
  })
})

describe('splitTerms', () => {
  it('keeps quoted phrases, groups and NOT together', () => {
    expect(splitTerms('index=os "Out of memory" NOT user=root (a OR b) status>=500')).toEqual([
      'index=os',
      '"Out of memory"',
      'NOT user=root',
      '(a OR b)',
      'status>=500',
    ])
  })
})

describe('relaxations', () => {
  // The regression: the model wrote "OOM", the log says "Out of memory". Dropping
  // that one term is the answer; index= and earliest= are never on offer.
  it('offers one relaxation per droppable term and pins scope terms', () => {
    const r = relaxations({ spl: 'index=os earliest=-30d "OOM" host=db-prod-01 | stats count by host' })
    expect(r.map((x) => x.label)).toEqual(['"OOM"', 'host=db-prod-01'])
    expect(r[0].query).toEqual({ spl: 'index=os earliest=-30d host=db-prod-01 | stats count by host' })
  })
  it('leaves a lone term and a top-level OR alone', () => {
    expect(relaxations({ spl: 'index=os' })).toEqual([])
    expect(relaxations({ spl: 'index=os Failed OR Invalid' })).toEqual([])
  })
  it('probes the base search as a count', () => {
    expect(buildRelaxProbe({ spl: 'index=os host=x | stats count by host' })).toEqual({ spl: 'index=os host=x | stats count' })
    expect(probeCount({ hits: { hits: [{ _source: { count: '42' } }] } } as ExecuteResponse)).toBe(42)
  })
})
