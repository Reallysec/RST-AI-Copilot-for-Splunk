// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'
import { byRank, intentLabel, rankLabel } from './triageRank'

describe('unrated triage clusters', () => {
  const rated = { priority_rank: 2, attack_intent: '暴力破解', rule_id: 'sig', rated: true }
  const unrated = { priority_rank: null, attack_intent: null, rule_id: 'Backup', rated: false }
  const legacy = { priority_rank: 999, attack_intent: 'unknown', rule_id: 'Backup', rated: false }

  it('shows — for rank and intent, not the placeholders', () => {
    expect(rankLabel(rated)).toBe('#2')
    expect(intentLabel(rated)).toBe('暴力破解')
    expect([rankLabel(unrated), intentLabel(unrated)]).toEqual(['—', '—'])
    expect([rankLabel(legacy), intentLabel(legacy)]).toEqual(['—', '—'])
  })

  it('sorts unrated after every rated cluster', () => {
    const rows = [unrated, { ...rated, priority_rank: 5 }, rated]
    expect(rows.sort(byRank).map((r) => r.priority_rank)).toEqual([2, 5, null])
  })

  it('old records without the flag keep their rank / intent fallback', () => {
    expect(rankLabel({ priority_rank: 3 })).toBe('#3')
    expect(intentLabel({ attack_intent: '', rule_id: 'sig' })).toBe('sig')
  })
})
