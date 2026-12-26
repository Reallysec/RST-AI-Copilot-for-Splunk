// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 检测规则（copilot_detection 生成 + copilot_deploy 部署/生命周期）。
 *
 * Elastic 版的 `api.detectionRule()` 出的是 Kibana 规则 JSON；这里出的是 Splunk
 * scheduled saved search（SPL + cron + 触发 + 严重度 + MITRE）。响应类型名沿用
 * Elastic 版的 `DetectionRuleResult`，DetectionRulePage 抄过来只改字段渲染。
 *
 * 部署那一组（deploy / list / enable / disable / update / delete）是本仓多出来
 * 的：Elastic 版只能导出 .ndjson 让人去 Kibana 手动导；Splunk 版直接写进本 app 的
 * savedsearches.conf（默认不调度，管理员复核后启用）。
 */
import { asBool, getJson, parseJson, postForm, readEntry } from './core'
import { getLang } from '@/lib/i18n'

export type RuleSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type RuleConfidence = 'low' | 'medium' | 'high'
/** `scheduled_search` = 核心 Splunk 告警；`correlation` = ES notable。 */
export type RuleType = 'scheduled_search' | 'correlation'

export interface DetectionRule {
  name: string
  description: string
  search: string
  cron_schedule: string
  earliest: string
  latest: string
  trigger_condition: string
  severity: RuleSeverity
  mitre: string[]
  notable: boolean
}

export interface DetectionRuleResult {
  rule: DetectionRule | null
  explanation: string
  confidence: RuleConfidence | ''
  confidence_reason?: string
  rule_type: string | null
}

/** 已部署到本 app 的 saved search（copilot_deploy op=list）。 */
export interface DeployedRule {
  name: string
  search: string
  description: string
  cron_schedule: string
  earliest: string
  latest: string
  severity: string
  is_scheduled: boolean
  disabled: boolean
  enabled: boolean
}

export async function detectionRule(params: {
  question: string
  index?: string
  sourcetype?: string
  rule_type_hint?: string
}): Promise<DetectionRuleResult> {
  const fields: Record<string, string> = { name: 'detection', natural_language: params.question, lang: getLang() }
  if (params.index && params.index !== '*') fields.index_hint = params.index
  if (params.sourcetype) fields.sourcetype_hint = params.sourcetype
  if (params.rule_type_hint) fields.rule_type_hint = params.rule_type_hint
  const c = readEntry(await postForm('copilot_detection', fields))
  const rule = parseJson<DetectionRule>(c.rule)
  if (typeof c.rule === 'string' && c.rule && !rule) throw new Error('detection rule parse failed')
  return {
    rule,
    explanation: String(c.explanation ?? ''),
    confidence: (String(c.confidence ?? '') as RuleConfidence | ''),
    confidence_reason: String(c.confidence_reason ?? ''),
    rule_type: String(c.rule_type ?? '') || null,
  }
}

/** `notable`: on = written with the ES notable action; no_es = the rule asked for a
 * notable but ES is not installed, so it went out as a plain alert; off = not asked. */
export async function deployDetection(
  rule: DetectionRule,
): Promise<{ ok: boolean; saved_search: string; updated: boolean; notable: 'on' | 'off' | 'no_es' }> {
  const c = readEntry(await postForm('copilot_deploy', { name: 'deploy', rule: JSON.stringify(rule) }))
  const n = String(c.notable ?? 'off')
  return {
    ok: asBool(c.ok), saved_search: String(c.saved_search ?? ''), updated: asBool(c.updated),
    notable: n === 'on' || n === 'no_es' ? n : 'off',
  }
}

export async function listDeployed(): Promise<DeployedRule[]> {
  return parseJson<DeployedRule[]>(readEntry(await getJson('copilot_deploy', { op: 'list' })).rules) ?? []
}

/** ATT&CK 覆盖（copilot_deploy op=mitre_coverage）：精简表 + 全站 saved searches 的技术命中。 */
export interface MitreTactic { id: string; name: string; short: string }
export interface MitreTechnique { id: string; name: string; tactics: string[]; is_sub: boolean }
export interface MitreRuleRef { name: string; app: string; own: boolean; enabled: boolean }
export interface MitreCoverage {
  attack: { attack_version: string; tactics: MitreTactic[]; techniques: MitreTechnique[] }
  techniques: Record<string, { count: number; rules: MitreRuleRef[] }>
  tactics: Array<MitreTactic & { total: number; covered: number }>
  total: number
  covered: number
  rules_scanned: number
}

export async function mitreCoverage(): Promise<MitreCoverage> {
  const c = readEntry(await getJson('copilot_deploy', { op: 'mitre_coverage' }))
  const cov = parseJson<Omit<MitreCoverage, 'attack'>>(c.coverage)
  const attack = parseJson<MitreCoverage['attack']>(c.attack)
  if (!cov || !attack) throw new Error('mitre_coverage: empty response')
  return { ...cov, attack }
}

/** `name` 是 admin 框架保留的表单字段；saved search 名走 rule_name。 */
export async function setDeployedState(ruleName: string, enable: boolean): Promise<boolean> {
  const c = readEntry(await postForm('copilot_deploy', { name: 'deploy', op: enable ? 'enable' : 'disable', rule_name: ruleName }))
  return asBool(c.ok)
}

export async function deleteDeployed(ruleName: string): Promise<boolean> {
  const c = readEntry(await postForm('copilot_deploy', { name: 'deploy', op: 'delete', rule_name: ruleName }))
  return asBool(c.ok)
}

export async function updateDeployed(rule: DetectionRule): Promise<boolean> {
  const c = readEntry(await postForm('copilot_deploy', { name: 'deploy', op: 'update', rule: JSON.stringify(rule) }))
  return asBool(c.ok)
}

const SEV_NUM: Record<string, string> = { info: '2', low: '3', medium: '4', high: '5', critical: '6' }

/** 规则 → savedsearches.conf stanza（与后端 copilot_deploy 写入的键一致；默认不调度）。 */
export function ruleToStanza(rule: DetectionRule): string {
  const lines = [
    `[${rule.name}]`,
    `description = ${rule.description}`,
    `search = ${rule.search}`,
    `cron_schedule = ${rule.cron_schedule}`,
    `enableSched = 0`,
    `dispatch.earliest_time = ${rule.earliest}`,
    `dispatch.latest_time = ${rule.latest}`,
    `counttype = number of events`,
    `relation = greater than`,
    `quantity = 0`,
    `alert.severity = ${SEV_NUM[rule.severity] ?? '3'}`,
    `alert.track = 1`,
  ]
  if (rule.notable) lines.push(`actions = notable`, `action.notable = 1`, `action.notable.param.rule_title = ${rule.name}`, `action.notable.param.severity = ${rule.severity}`)
  if (rule.mitre?.length) lines.push(`# MITRE ATT&CK: ${rule.mitre.join(', ')}`)
  return lines.join('\n')
}

/** 首页「保存为 Report / Alert」（copilot_deploy op=save_search）：存到用户自己在
 * search app 下的 saved/searches，Splunk 的 Reports / Alerts 页直接可见。 */
export async function saveSearch(req: {
  kind: 'report' | 'alert'
  name: string
  spl: string
  cron?: string
  description?: string
  earliest?: string
  latest?: string
}): Promise<{ ok: boolean; kind: string; saved_search: string; updated: boolean; url: string }> {
  const fields: Record<string, string> = {
    name: 'deploy', op: 'save_search', kind: req.kind, rule_name: req.name, spl: req.spl,
  }
  if (req.cron) fields.cron = req.cron
  if (req.description) fields.description = req.description
  if (req.earliest) fields.earliest = req.earliest
  if (req.latest) fields.latest = req.latest
  const c = readEntry(await postForm('copilot_deploy', fields))
  return {
    ok: c.ok === 'true', kind: String(c.kind ?? req.kind), saved_search: String(c.saved_search ?? req.name),
    updated: c.updated === 'true', url: String(c.url ?? ''),
  }
}

/** 降噪建议一键应用（admin）。后端先把规则四个字段备份进 copilot_state，撤销从备份还原。 */
export async function suppressApply(ruleName: string, suggestion: object): Promise<{ ok: boolean; kind: string }> {
  const c = readEntry(await postForm('copilot_deploy', {
    name: 'deploy', op: 'suppress_apply', rule_name: ruleName, suggestion: JSON.stringify(suggestion),
  }))
  return { ok: c.ok === 'true', kind: String(c.kind ?? '') }
}

export async function suppressRevert(ruleName: string): Promise<{ ok: boolean }> {
  const c = readEntry(await postForm('copilot_deploy', { name: 'deploy', op: 'suppress_revert', rule_name: ruleName }))
  return { ok: c.ok === 'true' }
}
