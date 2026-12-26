// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'
import { unverifiedValues } from './evidenceCheck'

describe('unverifiedValues', () => {
  const check = {
    version: 1,
    checked: 3,
    unverified: 1,
    items: [{ section: 'timeline' as const, index: 1, values: ['SRV-DEP-01'] }],
  }

  it('returns the unmatched values for a flagged item', () => {
    expect(unverifiedValues(check, 'timeline', 1)).toEqual(['SRV-DEP-01'])
  })

  it('is null for items that checked out, other sections, and old records', () => {
    expect(unverifiedValues(check, 'timeline', 0)).toBeNull()
    expect(unverifiedValues(check, 'affected_assets', 1)).toBeNull()
    expect(unverifiedValues(undefined, 'timeline', 1)).toBeNull()
  })

  it('tolerates a malformed archived check', () => {
    const bad = { version: 1, checked: 1, unverified: 1, items: [null, { section: 'timeline', index: 0, values: 'x' }] }
    expect(unverifiedValues(bad as never, 'timeline', 0)).toBeNull()
    expect(unverifiedValues({ items: 'x' } as never, 'timeline', 0)).toBeNull()
  })
})
