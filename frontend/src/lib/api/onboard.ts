// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 数据接入助手（copilot_onboard handler，P0-C）。Elastic 版没有这一页 —— 这是 Splunk 独有的
 * 痛点：新 sourcetype 进来要手写 props / rex / CIM。五个 op 全是 POST：
 * analyze（启发式）→ generate（LLM 出 spec，后端渲染 conf）→ dryrun（真数据算抽取率）
 * → apply（写目标 app 的 local/，先备份）→ rollback。
 */
import { parseJson, postForm, readEntry } from './core'
import { getLang } from '@/lib/i18n'

export interface OnboardTimestamp {
  value: string
  strptime: string
  time_format: string
  prefix: string
  hits: number
}

export interface OnboardAnalysis {
  format: 'json' | 'kv' | 'csv' | 'syslog' | 'multiline' | 'text' | 'empty' | 'unknown'
  line_count: number
  fields: string[]
  timestamp: OnboardTimestamp | null
  multiline: boolean
  sample_lines: string[]
  delimiter?: string
  header_present?: boolean
  host?: string
  program?: string
}

export interface OnboardExtraction {
  name: string
  regex: string
  fields: string[]
  source_field: string
}

export interface OnboardSpec {
  sourcetype: string
  format: string
  props: Record<string, string>
  extractions: OnboardExtraction[]
  evals: { field: string; expr: string }[]
  cim: { model: string; mapping: Record<string, string> }
  notes: string
  confidence: string
}

export interface OnboardCoverageField {
  field: string
  extracted: number
  ratio: number
  sample: string
}

export interface OnboardCoverage {
  total: number
  fields: OnboardCoverageField[]
  overall: number
  covered: number
  field_count: number
}

export interface OnboardCim {
  model: string
  required: string[]
  mapped: { field: string; source: string; ratio: number }[]
  missing: string[]
}

export interface OnboardApplyResult {
  app: string
  props: { path: string; backup: string }
  transforms?: { path: string; backup: string }
  reloaded: boolean
}

export interface OnboardRollbackResult {
  app: string
  props: { path: string; restored_from: string; removed: boolean }
  transforms: { path: string; restored_from: string; removed: boolean }
  reloaded: boolean
}

const EMPTY_ANALYSIS: OnboardAnalysis = {
  format: 'empty', line_count: 0, fields: [], timestamp: null, multiline: false, sample_lines: [],
}

function form(op: string, fields: Record<string, string | undefined>) {
  const out: Record<string, string> = { name: 'result', op, lang: getLang() }
  for (const [k, v] of Object.entries(fields)) if (v) out[k] = v
  return postForm('copilot_onboard', out)
}

export async function onboardAnalyze(input: { sample?: string; index?: string; sourcetype?: string }) {
  const c = readEntry(await form('analyze', input))
  return {
    analysis: parseJson<OnboardAnalysis>(c.analysis) ?? EMPTY_ANALYSIS,
    sample: String(c.sample ?? ''),
    sampleSource: String(c.sample_source ?? ''),
  }
}

export async function onboardGenerate(input: {
  sample: string
  sourcetype: string
  index?: string
  analysis?: OnboardAnalysis
}) {
  const c = readEntry(await form('generate', {
    sample: input.sample,
    sourcetype: input.sourcetype,
    index: input.index,
    analysis: input.analysis ? JSON.stringify(input.analysis) : undefined,
  }))
  const spec = parseJson<OnboardSpec>(c.spec)
  if (!spec) throw new Error('empty spec')
  return {
    spec,
    propsConf: String(c.props_conf ?? ''),
    transformsConf: String(c.transforms_conf ?? ''),
    engine: String(c.engine ?? ''),
  }
}

export async function onboardDryrun(input: { index: string; sourcetype: string; spec: OnboardSpec; props?: string; sampleSize?: number }) {
  const c = readEntry(await form('dryrun', {
    index: input.index,
    sourcetype: input.sourcetype,
    spec: JSON.stringify(input.spec),
    // The (possibly edited) props.conf text: the backend tests what Apply writes.
    props: input.props || undefined,
    sample_size: input.sampleSize ? String(input.sampleSize) : undefined,
  }))
  return {
    coverage: parseJson<OnboardCoverage>(c.coverage) ?? { total: 0, fields: [], overall: 0, covered: 0, field_count: 0 },
    cim: parseJson<OnboardCim>(c.cim) ?? { model: '', required: [], mapped: [], missing: [] },
    spl: String(c.spl ?? ''),
  }
}

export async function onboardApply(input: { app?: string; props: string; transforms?: string }) {
  const c = readEntry(await form('apply', input))
  return parseJson<OnboardApplyResult>(c.result)
}

export async function onboardRollback(input: { app?: string }) {
  const c = readEntry(await form('rollback', input))
  return parseJson<OnboardRollbackResult>(c.result)
}
