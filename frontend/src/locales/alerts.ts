// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 实时告警页。严重度和处置状态不在这里 —— 它们在 `common.ts`。 */
export type AlertsKey =
  | 'title'
  | 'originPoll'
  | 'originWebhook'
  | 'range1h'
  | 'range6h'
  | 'range24h'
  | 'range7d'
  | 'errLoad'
  | 'errLoadMore'
  | 'syncScopeStatus'
  | 'markedToast'
  | 'undo'
  | 'secOverview'
  | 'chartRate'
  | 'unitAlerts'
  | 'statsError'
  | 'noAlertsInWindow'
  | 'statsErrorDonut'
  | 'severityMix'
  | 'centerAlerts'
  | 'kpiAlerts'
  | 'kpiAlertsUnit'
  | 'kpiUrgent'
  | 'kpiNoisiest'
  | 'secFeed'
  | 'feedTitle'
  | 'showClosed'
  | 'hiddenClosed'
  | 'picked'
  | 'markHandled'
  | 'markFp'
  | 'markOpen'
  | 'clearSelection'
  | 'allClosed'
  | 'allClosedOne'
  | 'loadingMoreInline'
  | 'fetchingOlder'
  | 'loadMore'
  | 'noAlertsYet'
  | 'newAlerts'
  | 'newAlertsOne'
  | 'noMore'
  | 'secIngest'
  | 'filterSeverity'
  | 'filterAll'
  | 'sevWithCode'
  | 'rulePlaceholder'
  | 'views'
  | 'deleteView'
  | 'viewNamePlaceholder'
  | 'viewNameLabel'
  | 'saveView'
  | 'countAlerts'
  | 'group'
  | 'pausedOffTop'
  | 'resume'
  | 'pause'
  | 'sseConnected'
  | 'sseDisconnected'
  | 'liveShort'
  | 'reconnecting'
  | 'selectAlert'
  | 'collapseGroup'
  | 'expandGroup'
  | 'dispoAria'
  | 'errLoadIngest'
  | 'errSave'
  | 'ingestTitle'
  | 'fieldAlertIndex'
  | 'cursor'
  | 'pillPoll'
  | 'pillEnabled'
  | 'pillNotConfigured'
  | 'pillWebhook'
  | 'pillWebhookOn'
  | 'pillWebhookOff'
  | 'rowSummary'
  | 'rowRule'
  | 'rowRuleId'
  | 'rowSubject'
  | 'rowSubjectField'
  | 'rowTime'
  | 'rowOrigin'
  | 'rowSourceIndex'
  | 'rowSourceId'
  | 'rowIngestedAt'
  | 'rowEsStatus'
  | 'rowOwner'
  | 'rowDisposition'
  | 'assetContext'
  | 'confidence'
  | 'candidates'
  | 'resolving'
  | 'assetBusinessName'
  | 'assetCriticality'
  | 'assetCategory'
  | 'assetOwner'
  | 'assetDepartment'
  | 'assetNote'
  | 'assetNoteDrift'
  | 'noAssetContext'
  | 'rawJson'
  | 'investigateTitle'
  | 'investigate'
  | 'sendToTriageTitle'
  | 'sendToTriage'
  | 'triageSourceNote'
  | 'copyDocId'
  | 'openInSearch'
  | 'autoTriageTitle'
  | 'autoTriageRunNow'
  | 'autoTriageRunning'
  | 'autoTriageLastRun'
  | 'autoTriageNone'
  | 'autoTriageRun'
  | 'nounAlert'
  | 'nounAlerts'
  | 'nounCluster'
  | 'nounClusters'
  | 'autoTriageRunFailed'
  | 'pillActionRules'
  | 'pillActionRulesOne'
  | 'count24h'
  | 'autoTriageRuleHint'
  | 'autoTriageRuleLabel'
  | 'clearRuleFilter'
  | 'goTriage'

export const alertsCopy = {
  zh: {
    title: '实时告警',
    originPoll: '定时拉取',
    originWebhook: 'Webhook 推送',

    range1h: '1 小时',
    range6h: '6 小时',
    range24h: '24 小时',
    range7d: '7 天',

    errLoad: '加载告警失败',
    errLoadMore: '加载更多告警失败',
    syncScopeStatus: '处置状态',
    markedToast: '已标记 {n} 条为「{status}」',
    undo: '撤销',

    secOverview: '告警概览',
    chartRate: '告警速率',
    unitAlerts: '条',
    statsError: '概览算不出来：{err}',
    noAlertsInWindow: '这个时间窗里没有告警',
    statsErrorDonut: '概览算不出来，下面的告警流不受影响',
    severityMix: '严重度分布',
    centerAlerts: '告警',
    kpiAlerts: '告警',
    kpiAlertsUnit: '条',
    kpiUrgent: '高危以上',
    kpiNoisiest: '告警最多的规则',

    secFeed: '告警流',
    feedTitle: '告警流',
    showClosed: '显示已处置 / 误报',
    hiddenClosed: '已隐藏 {n} 条已处置 / 误报',
    picked: '已选 {n} 条',
    markHandled: '标记已处置',
    markFp: '标记误报',
    markOpen: '恢复未处置',
    clearSelection: '清除选择',
    allClosed: '已加载的 {n} 条告警都已处置 / 标记误报。',
    allClosedOne: '已加载的 {n} 条告警都已处置 / 标记误报。',
    loadingMoreInline: '正在加载更多…',
    fetchingOlder: '正在拉取更早的告警…',
    loadMore: '加载更多',
    noAlertsYet:'这个时间窗里没有告警。告警来自 Splunk ES 的 notable 索引；没装 ES 时可在下方「告警来源」把索引改成任意含告警的索引。',
    newAlerts: '{n} 条新告警',
    newAlertsOne: '{n} 条新告警',
    noMore: '没有更多了',
    secIngest:'告警来源与自动分诊',

    filterSeverity: '严重度',
    filterAll: '全部',
    sevWithCode: '{name}（{code}）',
    rulePlaceholder: '规则名/ID…',
    views: '视图',
    deleteView: '删除视图 {name}',
    viewNamePlaceholder: '视图名…',
    viewNameLabel: '新视图名称',
    saveView: '保存当前',
    countAlerts: '共 {n} 条',
    group: '分组',
    pausedOffTop: '离顶暂停中',
    resume: '继续',
    pause: '暂停',
    sseConnected:'轮询正常',
    sseDisconnected:'轮询失败，自动重试中',
    liveShort: '实时',
    reconnecting: '断开重连中',
    selectAlert: '选择此告警',
    collapseGroup: '收起分组',
    expandGroup: '展开分组',
    dispoAria: '处置状态（保存在你的账号下）',

    errLoadIngest:'加载告警来源失败',
    errSave: '保存失败',
    ingestTitle:'告警来源',
    fieldAlertIndex:'告警索引',
    cursor:'最近一条：{ts}',
    pillPoll:'轮询',
    pillEnabled:'正常',
    pillNotConfigured:'索引不存在',
    pillWebhook:'Alert action',
    pillWebhookOn:'已挂载',
    pillWebhookOff:'未挂载',

    rowSummary: 'AI 摘要',
    rowRule: '规则',
    rowRuleId: '规则 ID',
    rowSubject: '主体',
    rowSubjectField: '主体 · {field}',
    rowTime: '发生时间',
    rowOrigin: '来源',
    rowSourceIndex:'来源索引',
    rowSourceId:'事件 _cd',
    rowIngestedAt: '入库时间',
    rowEsStatus: 'ES 状态',
    rowOwner: '负责人',
    rowDisposition: 'ES 处置',

    assetContext: '资产语境',
    confidence: '置信 {level}',
    candidates: '{n} 个候选',
    resolving: '解析中…',
    assetBusinessName: '业务名',
    assetCriticality: '重要度',
    assetCategory: '类别',
    assetOwner: '负责人',
    assetDepartment: '部门',
    assetNote: '备注',
    assetNoteDrift: '当前值，可能漂移',
    noAssetContext: '无资产语境（未匹配到资产表/身份表）',
    rawJson: '原始 JSON',
    investigateTitle: '围绕该告警主体拉取上下文做深入调查',
    investigate: '深入调查',
    sendToTriageTitle: '把该告警送去批量分诊排优先级',
    sendToTriage: '送去分诊',
    triageSourceNote: '来自实时告警「{name}」',
    openInSearch: '在 Splunk Search 中打开',
    autoTriageTitle: '自动分诊',
    autoTriageRunNow: '立即分诊',
    autoTriageRunning: '分诊中…',
    autoTriageLastRun: '最近一次：{rule} · {n} 条告警 → {k} 簇 · {ts}',
    autoTriageNone: '还没有自动分诊记录',
    autoTriageRun: '{rule}：{n} 条告警 → {k} 簇',
    nounAlert: '告警',
    nounAlerts: '告警',
    nounCluster: '簇',
    nounClusters: '簇',
    autoTriageRunFailed: '分诊失败',
    pillActionRules: '{n} 条规则已挂载',
    pillActionRulesOne: '{n} 条规则已挂载',
    count24h: '24 小时内 {n} 条',
    autoTriageRuleHint: '规则名…',
    autoTriageRuleLabel: '要分诊的规则名',
    clearRuleFilter: '清除规则筛选',
    goTriage: '去批量分诊',
    copyDocId:'复制事件 ID',
  },
  en: {
    title: 'Alerts',
    originPoll: 'Polled',
    originWebhook: 'Webhook',

    range1h: '1 hour',
    range6h: '6 hours',
    range24h: '24 hours',
    range7d: '7 days',

    errLoad: 'Could not load alerts',
    errLoadMore: 'Could not load more alerts',
    syncScopeStatus: 'Disposition',
    markedToast: 'Marked {n} as "{status}"',
    undo: 'Undo',

    secOverview: 'Alert overview',
    chartRate: 'Alert rate',
    unitAlerts: 'alerts',
    statsError: 'Overview could not be computed: {err}',
    noAlertsInWindow: 'No alerts in this window',
    statsErrorDonut: 'The overview could not be computed; the feed below is unaffected',
    severityMix: 'Severity mix',
    centerAlerts: 'alerts',
    kpiAlerts: 'Alerts',
    kpiAlertsUnit: 'alerts',
    kpiUrgent: 'High and above',
    kpiNoisiest: 'Noisiest rule',

    secFeed: 'Alert feed',
    feedTitle: 'Alert feed',
    showClosed: 'Show handled / false positives',
    hiddenClosed: '{n} handled / false positives hidden',
    picked: '{n} selected',
    markHandled: 'Mark handled',
    markFp: 'Mark false positive',
    markOpen: 'Reopen',
    clearSelection: 'Clear selection',
    allClosed: 'All {n} loaded alerts are handled or marked false positive.',
    allClosedOne: 'The 1 loaded alert is handled or marked false positive.',
    loadingMoreInline: 'Loading more…',
    fetchingOlder: 'Fetching older alerts…',
    loadMore: 'Load more',
    noAlertsYet:'No alerts in this window. Alerts come from the Splunk ES notable index; without ES, point “Alert source” below at any index that holds alert events.',
    newAlerts: '{n} new alerts',
    newAlertsOne: '1 new alert',
    noMore: 'Nothing older',
    secIngest:'Alert source and auto-triage',

    filterSeverity: 'Severity',
    filterAll: 'All',
    sevWithCode: '{name} ({code})',
    rulePlaceholder: 'Rule name / ID…',
    views: 'Views',
    deleteView: 'Delete the view {name}',
    viewNamePlaceholder: 'View name…',
    viewNameLabel: 'New view name',
    saveView: 'Save current',
    countAlerts: '{n} loaded',
    group: 'Group',
    pausedOffTop: 'Paused (scrolled away from the top)',
    resume: 'Resume',
    pause: 'Pause',
    sseConnected:'Polling OK',
    sseDisconnected:'Poll failed, retrying',
    liveShort: 'Live',
    reconnecting: 'Reconnecting',
    selectAlert: 'Select this alert',
    collapseGroup: 'Collapse the group',
    expandGroup: 'Expand the group',
    dispoAria: 'Disposition (saved under your account)',

    errLoadIngest:'Failed to load the alert source',
    errSave: 'Save failed',
    ingestTitle:'Alert source',
    fieldAlertIndex:'Alert index',
    cursor:'Latest: {ts}',
    pillPoll:'Poll',
    pillEnabled:'OK',
    pillNotConfigured:'index missing',
    pillWebhook:'Alert action',
    pillWebhookOn:'attached',
    pillWebhookOff:'not attached',

    rowSummary: 'AI summary',
    rowRule: 'Rule',
    rowRuleId: 'Rule ID',
    rowSubject: 'Subject',
    rowSubjectField: 'Subject · {field}',
    rowTime: 'Occurred',
    rowOrigin: 'Origin',
    rowSourceIndex:'Source index',
    rowSourceId:'Event _cd',
    rowIngestedAt: 'Ingested',
    rowEsStatus: 'ES status',
    rowOwner: 'Owner',
    rowDisposition: 'ES disposition',

    assetContext: 'Asset context',
    confidence: 'Confidence: {level}',
    candidates: '{n} candidates',
    resolving: 'Resolving…',
    assetBusinessName: 'Business name',
    assetCriticality: 'Criticality',
    assetCategory: 'Category',
    assetOwner: 'Owner',
    assetDepartment: 'Department',
    assetNote: 'Note',
    assetNoteDrift: 'Current value — it may have drifted',
    noAssetContext: 'No asset context (no match in the asset or identity table)',
    rawJson: 'Raw JSON',
    investigateTitle: 'Pull context around this alert’s subject and investigate',
    investigate: 'Investigate',
    sendToTriageTitle: 'Send this alert to bulk triage for prioritisation',
    sendToTriage: 'Send to triage',
    triageSourceNote: 'From the alert "{name}"',
    openInSearch: 'Open in Splunk Search',
    autoTriageTitle: 'Auto-triage',
    autoTriageRunNow: 'Triage now',
    autoTriageRunning: 'Triaging…',
    autoTriageLastRun: 'Latest: {rule} · {n} {alerts} → {k} {clusters} · {ts}',
    autoTriageNone: 'No auto-triage runs yet',
    autoTriageRun: '{rule}: {n} {alerts} → {k} {clusters}',
    nounAlert: 'alert',
    nounAlerts: 'alerts',
    nounCluster: 'cluster',
    nounClusters: 'clusters',
    autoTriageRunFailed: 'Triage failed',
    pillActionRules: '{n} rules attached',
    pillActionRulesOne: '1 rule attached',
    count24h: '{n} in the last 24 h',
    autoTriageRuleHint: 'Rule name…',
    autoTriageRuleLabel: 'Rule name to triage',
    clearRuleFilter: 'Clear rule filter',
    goTriage: 'Open triage',
    copyDocId:'Copy event ID',
  },
} satisfies Bundle<AlertsKey>
