// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 运营报告页。样板见 `shell.ts` 开头。 */
export type ReportsKey =
  | 'patrolUnknownError'
  | 'patrolLoadFailed'
  | 'prvHealthy'
  | 'prvFailing'
  | 'prvDisabled'
  | 'title'
  | 'secPeriod'
  | 'periodDaily'
  | 'periodDailyHint'
  | 'periodWeekly'
  | 'periodWeeklyHint'
  | 'periodMonthly'
  | 'periodMonthlyHint'
  | 'regenerate'
  | 'langStale'
  | 'langRegenerate'
  | 'emptyPick'
  | 'generating'
  | 'secPatrol'
  | 'patrolTitle'
  | 'patrolEmpty'
  | 'noBody'
  | 'downloadMd'
  | 'openTicket'
  | 'ticketLinked'
  | 'ticketTitlePrefix'
  | 'healthTitle'
  | 'healthWriteOk'
  | 'healthWriteFail'
  | 'healthAuditOn'
  | 'healthAuditOff'
  | 'triageTitle'
  | 'triageSummary'
  | 'triageSummaryOne'
  | 'triageHigh'
  | 'legacyPill'
  | 'legacyBody'
  | 'reportRange'
  | 'secExec'
  | 'secTimeline'
  | 'timelineTitle'
  | 'unitAlerts'
  | 'noAlertsInPeriod'
  | 'severityMix'
  | 'centerAlerts'
  | 'secTopRulesEntities'
  | 'topRules'
  | 'topEntities'
  | 'secBaseline'
  | 'baselineTitle'
  | 'baselineEmpty'
  | 'passRate'
  | 'lastRun'
  | 'secByAction'
  | 'byActionTitle'
  | 'noActionData'
  | 'secTopIndexUser'
  | 'topIndexes'
  | 'successRate'
  | 'topUsers'
  | 'secProviders'
  | 'providersTitle'
  | 'providersEmpty'
  | 'colStatus'
  | 'secFullReport'
  | 'markdownTitle'
  | 'noData'
  | 'kpiTotal'
  | 'kpiUrgent'
  | 'kpiEntities'
  | 'kpiAnalyzed'
  | 'chartCount'

export const reportsCopy = {
  zh: {
    patrolUnknownError: '未知错误',
    patrolLoadFailed: '巡检报告读取失败：{err}',
    prvHealthy: '正常',
    prvFailing: '失败中',
    prvDisabled: '已停用',
    title: '运营报告',
    secPeriod: '报告周期与时间区间',
    periodDaily: '日报',
    periodDailyHint: '过去 24 小时',
    periodWeekly: '周报',
    periodWeeklyHint: '过去 7 天',
    periodMonthly: '月报',
    periodMonthlyHint: '过去 30 天',
    regenerate: '重新生成',
    langStale: '这份报告是用 English 生成的，正文 Markdown 仍是 English。',
    langRegenerate: '用中文重新生成',
    emptyPick: '选一个周期，生成本期安全运营报告',
    generating: '正在汇总告警态势与合规数据…',

    secPatrol: '自动巡检归档',
    patrolTitle: '自动巡检历史',
    patrolEmpty:
      '还没有自动巡检报告。要投递到飞书等通道，在「对外通道」页配置。',
    noBody: '（无正文）',
    downloadMd: '下载 .md',
    openTicket: '开工单',
    ticketLinked: '工单 {key}',
    ticketTitlePrefix: '安全巡检报告',
    healthTitle: '系统健康巡检',
    healthWriteOk: '归档写入正常',
    healthWriteFail: '归档写入失败',
    healthAuditOn: '审计已开',
    healthAuditOff: '审计未开',
    triageTitle: '告警分诊巡检',
    triageSummary: '分诊 {n} 簇',
    triageSummaryOne: '分诊 {n} 簇',
    triageHigh: ' · 高危 {n}',

    legacyPill: '旧格式报告',
    legacyBody: '此报告为旧版结构，无法显示分层卡片。若刚升级了 App，请重启 Splunk 后重新生成。',
    reportRange: '{start} → {end} · 生成于 {generated}',

    secExec: '执行摘要',
    secTimeline: '告警时间线与严重度分布',
    timelineTitle: '告警时间线',
    unitAlerts: '条',
    noAlertsInPeriod: '这个周期没有告警',
    severityMix: '严重度分布',
    centerAlerts: '告警',

    secTopRulesEntities: 'Top 规则与 Top 实体',
    topRules: 'Top 规则',
    topEntities: 'Top 实体',

    secBaseline: '基线巡检',
    baselineTitle: '基线',
    baselineEmpty: '周期内无基线巡检',
    passRate: '通过率',
    lastRun: '最近一次运行 {time}',

    secByAction: '调用按动作分布',
    byActionTitle: '按动作分布',
    noActionData: '无 action 数据',

    secTopIndexUser: 'Top 索引与 Top 用户',
    topIndexes: 'Top 索引',
    successRate: '调用成功率 {rate}%',
    topUsers: 'Top 用户',

    secProviders: '模型服务健康',
    providersTitle: 'Provider 健康',
    providersEmpty: '暂无可用的模型服务',
    colStatus: '状态',

    secFullReport: '报告全文',
    markdownTitle: 'Markdown 全文',
    noData: '无数据',

    kpiTotal: '告警总数',
    kpiUrgent: '严重 + 高危',
    kpiEntities: '受影响实体',
    kpiAnalyzed: '已分析',
    chartCount: '次数',
  },
  en: {
    patrolUnknownError: 'unknown error',
    patrolLoadFailed: 'Could not load patrol reports: {err}',
    prvHealthy: 'healthy',
    prvFailing: 'failing',
    prvDisabled: 'disabled',
    title: 'Reports',
    secPeriod: 'Reporting period',
    periodDaily: 'Daily',
    periodDailyHint: 'Last 24 hours',
    periodWeekly: 'Weekly',
    periodWeeklyHint: 'Last 7 days',
    periodMonthly: 'Monthly',
    periodMonthlyHint: 'Last 30 days',
    regenerate: 'Regenerate',
    langStale: 'This report was generated in 中文, so its Markdown body is still in 中文.',
    langRegenerate: 'Regenerate in English',
    emptyPick: 'Pick a period to generate its security operations report',
    generating: 'Aggregating alert posture and compliance data…',

    secPatrol: 'Scheduled report archive',
    patrolTitle: 'Scheduled reports',
    patrolEmpty:
      'No scheduled reports yet. To deliver them to Feishu or another channel, set one up on the Notify page.',
    noBody: '(no body)',
    downloadMd: 'Download .md',
    openTicket: 'Open ticket',
    ticketLinked: 'Ticket {key}',
    ticketTitlePrefix: 'Security ops report',
    healthTitle: 'System health check',
    healthWriteOk: 'Archive write OK',
    healthWriteFail: 'Archive write failed',
    healthAuditOn: 'Audit on',
    healthAuditOff: 'Audit off',
    triageTitle: 'Alert triage sweep',
    triageSummary: '{n} triage clusters',
    triageSummaryOne: '1 triage cluster',
    triageHigh: ' · {n} high',

    legacyPill: 'Legacy format',
    legacyBody:
      'This report uses the old structure and cannot be shown as tiered cards. If you just upgraded the app, restart Splunk and regenerate it.',
    reportRange: '{start} → {end} · generated {generated}',

    secExec: 'Executive summary',
    secTimeline: 'Alert timeline and severity mix',
    timelineTitle: 'Alert timeline',
    unitAlerts: 'alerts',
    noAlertsInPeriod: 'No alerts in this period',
    severityMix: 'Severity mix',
    centerAlerts: 'alerts',

    secTopRulesEntities: 'Top rules and top entities',
    topRules: 'Top rules',
    topEntities: 'Top entities',

    secBaseline: 'Baseline checks',
    baselineTitle: 'Baseline',
    baselineEmpty: 'No baseline run in this period',
    passRate: 'Pass rate',
    lastRun: 'Last run {time}',

    secByAction: 'Calls by action',
    byActionTitle: 'By action',
    noActionData: 'No action data',

    secTopIndexUser: 'Top indices and top users',
    topIndexes: 'Top indices',
    successRate: '{rate}% of calls succeeded',
    topUsers: 'Top users',

    secProviders: 'Model provider health',
    providersTitle: 'Provider health',
    providersEmpty: 'No model provider available',
    colStatus: 'Status',

    secFullReport: 'Full report',
    markdownTitle: 'Markdown source',
    noData: 'No data',

    kpiTotal: 'Alerts',
    kpiUrgent: 'Critical + high',
    kpiEntities: 'Entities affected',
    kpiAnalyzed: 'Analysed',
    chartCount: 'Calls',
  },
} satisfies Bundle<ReportsKey>
