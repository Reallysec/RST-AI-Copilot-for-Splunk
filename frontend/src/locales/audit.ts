// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 调用审计页。样板见 `shell.ts` 开头。 */
export type AuditKey =
  | 'title'
  | 'descCount'
  | 'descCountOne'
  | 'kpiCalls'
  | 'kpiCallsUnit'
  | 'kpiFailed'
  | 'kpiLatency'
  | 'secOverview'
  | 'chartVolume'
  | 'unitCalls'
  | 'noCallsInWindow'
  | 'actionMix'
  | 'centerCalls'
  | 'secEvents'
  | 'gridEmptyOn'
  | 'cardEventsTitle'
  | 'paginationInfo'
  | 'colTime'
  | 'viewDetail'
  | 'actionAll'
  | 'outcomeAll'
  | 'userPlaceholder'
  | 'filters'
  | 'clearFilters'
  | 'filterAction'
  | 'filterOutcome'
  | 'filterUser'
  | 'filterIndex'
  | 'exportCsv'
  | 'userAria'
  | 'clearUser'
  | 'indexPlaceholder'
  | 'querying'
  | 'query'
  | 'detailTitle'
  | 'hideRawJson'
  | 'showRawJson'
  | 'copyJson'
  // 后端 action 名的页面说法
  | 'actGenerate'
  | 'actExecute'
  | 'actExplain'
  | 'actExplainLog'
  | 'actExplainResult'
  | 'actInvestigate'
  | 'actInvestigateAlert'
  | 'actTriage'
  | 'actTriageBatch'
  | 'actDetectionRule'
  | 'actDetectionRuleGenerate'
  | 'actDetectionRuleCopilot'
  | 'actBaseline'
  | 'actPlatformCheckup'
  | 'actPlatformTroubleshoot'
  | 'actPlatformInterpret'
  | 'actFieldDict'
  | 'actKibanaLink'
  | 'actIncidentReport'
  | 'actReport'
  | 'actContentApply'
  | 'actContentRollback'
  | 'actReleaseStaged'
  | 'actFeedback'
  | 'actEulaAccepted'
  | 'actLicenseTermsAccepted'
  | 'actFeedbackReviewed'
  | 'actPreview'
  | 'actDeploy'
  | 'actDeployDelete'
  | 'actEnrichImport'
  | 'actNotify'
  | 'actKb'
  // 并入的用量 / 差评复审
  | 'secUsage'
  | 'kpiTokens'
  | 'kpiTokensIn'
  | 'kpiTokensOut'
  | 'kpiCost'
  | 'kpiBudget'
  | 'budgetUnset'
  | 'budgetOver'
  | 'usageNote'
  | 'filterRating'
  | 'ratingDown'
  | 'ratingUp'
  | 'reviewReviewed'
  | 'reviewIgnored'
  | 'markReviewed'
  | 'markIgnored'
  | 'markUndo'

export const auditCopy = {
  zh: {
    title: '调用审计',
    descCount: '{n} 条 · 来源 {index}',

    descCountOne: '{n} 条 · 来源 {index}',


    kpiCalls: '调用',
    kpiCallsUnit: '次',
    kpiFailed: '失败',
    kpiLatency: '耗时 P50 / P95',

    secOverview: '调用概览',
    chartVolume: '调用量',
    unitCalls: '次',
    noCallsInWindow: '这个时间窗里没有调用',
    actionMix: '动作分布',
    centerCalls: '调用',

    secEvents: '事件列表',
    gridEmptyOn: '审计已启用，但当前时间窗内没有事件。',
    cardEventsTitle: '事件列表',
    paginationInfo: '{from} - {to} / 共 {count} 条',

    colTime: '时间',
    viewDetail: '查看详情',
    actionAll: 'action：全部',
    outcomeAll: 'outcome：全部',
    userPlaceholder: 'user（精确）',
    filters: '筛选',
    clearFilters: '清除',
    filterAction: '动作',
    filterOutcome: '结果',
    filterUser: '用户',
    filterIndex: '索引',
    exportCsv: '导出 CSV',
    userAria: '按 user 过滤',
    clearUser: '清空 user',
    indexPlaceholder: 'index（全部）',
    querying: '查询中',
    query: '查询',

    detailTitle: '审计事件详情',
    hideRawJson: '收起完整 JSON',
    showRawJson: '查看完整 JSON',
    copyJson: '复制 JSON',

    actGenerate: '生成查询',
    actExecute: '执行查询',
    actExplain: '解读',
    actExplainLog: '日志解读',
    actExplainResult: '结果解读',
    actInvestigate: '调查',
    actInvestigateAlert: '告警调查',
    actTriage: '分诊',
    actTriageBatch: '批量分诊',
    actDetectionRule: '检测规则',
    actDetectionRuleGenerate: '生成检测规则',
    actDetectionRuleCopilot: '检测规则助手',
    actBaseline: '基线巡检',
    actPlatformCheckup: '平台体检',
    actPlatformTroubleshoot: '排错向导',
    actPlatformInterpret: '体检解读',
    actFieldDict: '字段字典',
    actKibanaLink: 'Splunk 跳转',
    actIncidentReport: '事件报告',
    actReport: '运营报告',
    actContentApply: '内容包生效',
    actContentRollback: '内容包回滚',
    actReleaseStaged: '版本暂存',
    actFeedback: '反馈',
    actEulaAccepted: '同意 EULA',
    actLicenseTermsAccepted: '同意商业许可协议',
    actFeedbackReviewed: '反馈复审',
    actPreview: '试跑查询',
    actDeploy: '部署规则',
    actDeployDelete: '删除规则',
    actEnrichImport: '资产导入',
    actNotify: '通知',
    actKb: '知识库',

    secUsage: 'Token 用量（本月）',
    kpiTokens: 'Token 总量',
    kpiTokensIn: '输入 token',
    kpiTokensOut: '输出 token',
    kpiCost: '预估成本',
    kpiBudget: '月度预算',
    budgetUnset: '未设预算',
    budgetOver: '超预算',
    usageNote: '仅统计上报 token 的调用；agentic 引擎不上报，不计入。预算与单价在 copilot.conf [usage]。',
    filterRating: '反馈',
    ratingDown: '仅差评',
    ratingUp: '仅好评',
    reviewReviewed: '已复审',
    reviewIgnored: '已忽略',
    markReviewed: '标为已复审',
    markIgnored: '忽略',
    markUndo: '撤销',
  },
  en: {
    title: 'Audit log',
    descCount: '{n} events · source {index}',

    descCountOne: '1 event · source {index}',

    kpiCalls: 'Calls',
    kpiCallsUnit: 'calls',
    kpiFailed: 'Failed',
    kpiLatency: 'Latency P50 / P95',

    secOverview: 'Call overview',
    chartVolume: 'Call volume',
    unitCalls: 'calls',
    noCallsInWindow: 'No calls in this window',
    actionMix: 'By action',
    centerCalls: 'calls',

    secEvents: 'Events',
    gridEmptyOn: 'Auditing is on, but there are no events in this window.',
    cardEventsTitle: 'Events',
    paginationInfo: '{from} - {to} of {count}',

    colTime: 'Time',
    viewDetail: 'View details',
    actionAll: 'action: all',
    outcomeAll: 'outcome: all',
    userPlaceholder: 'user (exact)',
    filters: 'Filters',
    clearFilters: 'Clear',
    filterAction: 'Action',
    filterOutcome: 'Outcome',
    filterUser: 'User',
    filterIndex: 'Index',
    exportCsv: 'Export CSV',
    userAria: 'Filter by user',
    clearUser: 'Clear the user filter',
    indexPlaceholder: 'index (all)',
    querying: 'Querying',
    query: 'Query',

    detailTitle: 'Audit event',
    hideRawJson: 'Hide the raw JSON',
    showRawJson: 'Show the raw JSON',
    copyJson: 'Copy JSON',

    actGenerate: 'Generate query',
    actExecute: 'Run query',
    actExplain: 'Explain',
    actExplainLog: 'Explain a log',
    actExplainResult: 'Explain a result',
    actInvestigate: 'Investigate',
    actInvestigateAlert: 'Investigate an alert',
    actTriage: 'Triage',
    actTriageBatch: 'Bulk triage',
    actDetectionRule: 'Detection rule',
    actDetectionRuleGenerate: 'Generate a detection rule',
    actDetectionRuleCopilot: 'Detection rule copilot',
    actBaseline: 'Baseline run',
    actPlatformCheckup: 'Platform checkup',
    actPlatformTroubleshoot: 'Guided troubleshooting',
    actPlatformInterpret: 'Checkup readout',
    actFieldDict: 'Field dictionary',
    actKibanaLink: 'Splunk hand-off',
    actIncidentReport: 'Incident report',
    actReport: 'Operations report',
    actContentApply: 'Content pack applied',
    actContentRollback: 'Content pack rolled back',
    actReleaseStaged: 'Release staged',
    actFeedback: 'Feedback',
    actEulaAccepted: 'EULA accepted',
    actLicenseTermsAccepted: 'Commercial license accepted',
    actFeedbackReviewed: 'Feedback reviewed',
    actPreview: 'Preview query',
    actDeploy: 'Deploy rule',
    actDeployDelete: 'Delete rule',
    actEnrichImport: 'Asset import',
    actNotify: 'Notification',
    actKb: 'Knowledge base',

    secUsage: 'Token usage (this month)',
    kpiTokens: 'Total tokens',
    kpiTokensIn: 'Prompt tokens',
    kpiTokensOut: 'Completion tokens',
    kpiCost: 'Est. cost',
    kpiBudget: 'Monthly budget',
    budgetUnset: 'No budget set',
    budgetOver: 'over budget',
    usageNote: 'Only calls that report tokens are counted; the agentic engine does not. Budget and prices live in copilot.conf [usage].',
    filterRating: 'Feedback',
    ratingDown: 'Downvotes only',
    ratingUp: 'Upvotes only',
    reviewReviewed: 'Reviewed',
    reviewIgnored: 'Ignored',
    markReviewed: 'Mark reviewed',
    markIgnored: 'Ignore',
    markUndo: 'Undo',
  },
} satisfies Bundle<AuditKey>

/** 后端 `audit.write_event(...)` 的第一个实参 → 文案键。缺的按原样显示。 */
export const ACTION_KEY: Record<string, AuditKey> = {
  // Splunk 版 copilot_audit.record(operation, …) 的名字
  nl2spl: 'actGenerate',
  preview: 'actPreview',
  investigate_notify: 'actInvestigateAlert',
  triage_action: 'actTriage',
  triage_alert: 'actTriage',
  triage_escalate: 'actTriage',
  detection: 'actDetectionRuleGenerate',
  deploy: 'actDeploy',
  deploy_delete: 'actDeployDelete',
  enrich_import: 'actEnrichImport',
  feedback_reviewed: 'actFeedbackReviewed',
  notify_target_upsert: 'actNotify',
  notify_test_send: 'actNotify',
  kb_add: 'actKb',
  kb_search: 'actKb',
  generate: 'actGenerate',
  execute: 'actExecute',
  explain: 'actExplain',
  explain_log: 'actExplainLog',
  explain_result: 'actExplainResult',
  investigate: 'actInvestigate',
  investigate_alert: 'actInvestigateAlert',
  triage: 'actTriage',
  triage_batch: 'actTriageBatch',
  detection_rule: 'actDetectionRule',
  detection_rule_generate: 'actDetectionRuleGenerate',
  detection_rule_copilot: 'actDetectionRuleCopilot',
  baseline: 'actBaseline',
  platform_checkup: 'actPlatformCheckup',
  platform_troubleshoot: 'actPlatformTroubleshoot',
  platform_interpret: 'actPlatformInterpret',
  field_dict: 'actFieldDict',
  kibana_link: 'actKibanaLink',
  incident_report: 'actIncidentReport',
  report: 'actReport',
  content_apply: 'actContentApply',
  content_rollback: 'actContentRollback',
  release_staged: 'actReleaseStaged',
  feedback: 'actFeedback',
  eula_accepted: 'actEulaAccepted',
  license_terms_accepted: 'actLicenseTermsAccepted',
}
