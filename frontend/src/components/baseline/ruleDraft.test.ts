// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import type { BaselineRuleDoc } from '@/lib/api'

import { draftFromRule, ruleFromDraft } from './ruleDraft'

const CIS: BaselineRuleDoc = {
  rule_id: 'CIS-1.1',
  title: 'No world-writable files',
  category: 'filesystem',
  platform: 'linux',
  severity: 'high',
  judge: { operator: 'expect_empty', field: 'path', on_missing: 'error' },
  collect: { query: '| tstats count by path', query_name: 'ww', coverage_query: '| tstats count by dest' },
  standard_refs: ['CIS 1.1'],
  remediation_template: 'chmod o-w {path}',
  depends_on: 'CIS-1.0',
  enabled: true,
}

describe('ruleFromDraft', () => {
  it('keeps the coverage gate and dependency the form does not show', () => {
    const draft = { ...draftFromRule(CIS), title: 'Renamed' }
    const out = ruleFromDraft(draft, CIS)
    expect(out.title).toBe('Renamed')
    expect(out.collect).toEqual({ query: '| tstats count by path', query_name: 'ww', coverage_query: '| tstats count by dest' })
    expect(out.depends_on).toBe('CIS-1.0')
  })

  it('takes the edited query and still keeps the coverage query', () => {
    const draft = { ...draftFromRule(CIS), query: '| tstats count by path, dest' }
    expect(ruleFromDraft(draft, CIS).collect?.coverage_query).toBe('| tstats count by dest')
    expect(ruleFromDraft(draft, CIS).collect?.query).toBe('| tstats count by path, dest')
  })

  it('a new rule carries no collect extras or dependency', () => {
    const draft = { ...draftFromRule(null), rule_id: 'X-1', title: 'x', field: 'f', query: '| makeresults' }
    const out = ruleFromDraft(draft, null)
    expect(out.collect).toEqual({ query: '| makeresults' })
    expect(out).not.toHaveProperty('depends_on')
  })

  it('manual_review keeps the coverage query but sends no collect query', () => {
    const draft = { ...draftFromRule(CIS), operator: 'manual_review' as const }
    const out = ruleFromDraft(draft, CIS)
    expect(out.collect?.query).toBe('')
    expect(out.collect?.coverage_query).toBe('| tstats count by dest')
  })
})
