// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { BaselineRuleDoc } from '@/lib/api'

/* Rule editor form model, kept out of the component file so it can be tested. */

export const OPERATORS = [
  'expect_empty',
  'expect_nonempty',
  'equals',
  'not_equals',
  'gte',
  'lte',
  'manual_review',
  'eol',
] as const

export type Operator = (typeof OPERATORS)[number]

export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const

export const ON_MISSING = ['pass', 'fail', 'error'] as const

/** equals / not_equals / gte / lte / expect_empty / expect_nonempty compare a field. */
export function operatorNeedsField(op: string): boolean {
  return ['equals', 'not_equals', 'gte', 'lte', 'expect_empty', 'expect_nonempty'].includes(op)
}
/** equals / not_equals / gte / lte also need an expected value. */
export function operatorNeedsExpected(op: string): boolean {
  return ['equals', 'not_equals', 'gte', 'lte'].includes(op)
}
/** Every operator except manual_review requires a collect query. */
export function operatorNeedsQuery(op: string): boolean {
  return op !== 'manual_review'
}

export type Draft = {
  rule_id: string
  title: string
  category: string
  platform: string
  severity: (typeof SEVERITIES)[number]
  operator: Operator
  field: string
  expected: string
  on_missing: (typeof ON_MISSING)[number]
  query: string
  remediation_template: string
  standard_refs: string
  enabled: boolean
}

export function draftFromRule(rule: BaselineRuleDoc | null): Draft {
  return {
    rule_id: rule?.rule_id ?? '',
    title: rule?.title ?? '',
    category: rule?.category ?? '',
    platform: rule?.platform ?? '',
    severity: rule?.severity ?? 'medium',
    operator: (rule?.judge.operator as Operator) ?? 'expect_empty',
    field: rule?.judge.field ?? '',
    expected: rule?.judge.expected ?? '',
    on_missing: rule?.judge.on_missing ?? 'error',
    query: rule?.collect?.query ?? '',
    remediation_template: rule?.remediation_template ?? '',
    standard_refs: (rule?.standard_refs ?? []).join(', '),
    enabled: rule?.enabled !== false,
  }
}

/**
 * Form → rule. The form edits only some fields; the backend replaces the whole
 * stored rule, so what the form does not show (collect.coverage_query / query_name,
 * depends_on) is carried over from the rule being edited. Dropping coverage_query
 * turned an expect_empty rule into a pass for hosts that send no data at all.
 */
export function ruleFromDraft(draft: Draft, initial: BaselineRuleDoc | null): BaselineRuleDoc {
  const op = draft.operator
  const showField = operatorNeedsField(op)
  const showExpected = operatorNeedsExpected(op)
  const showQuery = operatorNeedsQuery(op)
  const refs = draft.standard_refs
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  const kept = initial?.collect
  const collect =
    showQuery || kept?.coverage_query || kept?.query_name
      ? { ...(kept ?? {}), query: showQuery ? draft.query : '' }
      : undefined
  return {
    rule_id: draft.rule_id.trim(),
    title: draft.title.trim(),
    category: draft.category.trim(),
    platform: draft.platform.trim(),
    severity: draft.severity,
    judge: {
      operator: op,
      ...(showField ? { field: draft.field.trim() } : {}),
      ...(showExpected ? { expected: draft.expected.trim() } : {}),
      on_missing: draft.on_missing,
    },
    ...(collect ? { collect } : {}),
    ...(initial?.depends_on ? { depends_on: initial.depends_on } : {}),
    standard_refs: refs,
    remediation_template: draft.remediation_template,
    enabled: draft.enabled,
  }
}
