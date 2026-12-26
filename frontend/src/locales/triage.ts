// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 批量分诊页。处置状态（未处置 / 已处置 / 误报 / 升级）不在这里，它在
    `common.ts` —— 这一页、深入调查弹窗、实时告警三处共用。 */
export type TriageKey =
  | 'clusterAlertsOne'
  | 'runClustersOne'
  | 'clusterAlerts'
  | 'runClusters'
  | 'title'
  | 'syncScopeStatus'
  | 'confirmEscalate'
  | 'okDispatched'
  | 'okDispatchedOne'
  | 'warnNoChannel'
  | 'writeBackEs'
  | 'writeBackEsOk'
  | 'writeBackEsOkOne'
  | 'writeBackEsUnchanged'
  | 'writeBackEsUnchangedOne'
  | 'writeBackEsErr'
  | 'errEscalate'
  | 'handoffReceived'
  | 'handoffReceivedOne'
  | 'runLoaded'
  | 'archiveLoaded'
  | 'colEs'
  | 'esStateLabel'
  | 'esStateMissing'
  | 'writeBackNotEs'
  | 'writeBackEsSkippedOpen'
  | 'writeBackEsSkippedOpenOne'
  | 'writeBackWaitStatuses'
  | 'confirmReopenEsIds'
  | 'confirmReopenEsIdsOne'
  | 'writeBackEsSkippedInvalid'
  | 'writeBackEsSkippedInvalidOne'
  | 'writeBackEsReopenDeclined'
  | 'writeBackEsReopenDeclinedOne'
  | 'writeBackEsSkippedNotEs'
  | 'writeBackEsSkippedNotEsOne'
  | 'truncateNote'
  | 'errIndexRequired'
  | 'errQueryJson'
  | 'errRequest'
  | 'promptSaveNote'
  | 'okSaved'
  | 'errSave'
  | 'secSubmit'
  | 'switchToEs'
  | 'fieldIndex'
  | 'fieldQuery'
  | 'fieldWindow'
  | 'unitMin'
  | 'advanced'
  | 'raiseCap'
  | 'fieldMaxAlerts'
  | 'fieldMaxClusters'
  | 'start'
  | 'running'
  | 'secResult'
  | 'ragUsed'
  | 'ragUsedOne'
  | 'degradedFallback'
  | 'truncatedClusters'
  | 'truncatedClustersOne'
  | 'sevMix'
  | 'centerClusters'
  | 'sevMixEmpty'
  | 'saveRun'
  | 'exportCsv'
  | 'countAll'
  | 'countAllOne'
  | 'countFiltered'
  | 'filterBySeverity'
  | 'sevAll'
  | 'sevOption'
  | 'filterByStatus'
  | 'statusAll'
  | 'noMatchingClusters'
  | 'kpiTotalLabel'
  | 'kpiTotalLabelOne'
  | 'kpiTotal'
  | 'kpiScored'
  | 'kpiUrgent'
  | 'likelyFp'
  | 'notRated'
  | 'dispositionLabel'
  | 'colSeverity'
  | 'colIntent'
  | 'colSubject'
  | 'colCount'
  | 'colSpan'
  | 'colActions'
  | 'queueTitle'
  | 'sheetAlerts'
  | 'sheetAlertsOne'
  | 'bulkSelected'
  | 'bulkSelectedOne'
  | 'clearSelection'
  | 'recommendation'
  | 'alertIdsLabel'
  | 'showAlertIds'
  | 'addToCompareTitle'
  | 'inCompare'
  | 'compare'
  | 'investigateTitle'
  | 'investigate'
  | 'loadingLine'
  | 'loadingSlowHint'
  | 'secCompare'
  | 'compareHeading'
  | 'clearCompare'
  | 'removeFromCompare'
  | 'pastRuns'
  | 'errLoadRuns'
  | 'loadFailed'
  | 'noSavedRuns'
  | 'noNote'
  | 'noiseTitle'
  | 'noiseDesc'
  | 'noiseOpen'
  | 'noiseLoading'
  | 'noiseEmpty'
  | 'noiseErr'
  | 'noiseSourceErr'
  | 'noiseColRule'
  | 'noiseColTotal'
  | 'noiseColFpRate'
  | 'noiseColSubjects'
  | 'noiseColActions'
  | 'noiseJudged'
  | 'noiseNoisy'
  | 'noiseSuggest'
  | 'noiseSuggesting'
  | 'noiseNoSuggestions'
  | 'noiseNotSavedSearch'
  | 'noiseKindThreshold'
  | 'noiseKindSuppress'
  | 'noiseKindExclude'
  | 'noiseEstimate'
  | 'noiseEstimateOne'
  | 'noiseEstimateUnverified'
  | 'noiseRisk'
  | 'noiseApply'
  | 'noiseApplied'
  | 'noiseRevert'
  | 'noiseReverted'
  | 'noiseApplyErr'
  | 'noiseCopy'
  | 'noiseCopied'
  | 'closeDetails'
  | 'copySubject'
  | 'noiseSuppressLine'

export const triageCopy = {
  zh: {
    clusterAlertsOne: '{n} 条告警',
    runClustersOne: '{n} 个簇',
    clusterAlerts: '{n} 条告警',
    runClusters: '{n} 个簇',
    title: '批量分诊',
    syncScopeStatus: '处置状态',
    confirmEscalate: '已标记为升级。是否推送给值班 / 飞书群？',
    okDispatched: '已推送给 {n} 个值班渠道',
    okDispatchedOne: '已推送给 {n} 个值班渠道',
    writeBackEs: '写回 ES',
    writeBackEsOk: '已把 {n} 条 notable 的处置写回 ES',
    writeBackEsOkOne: '已把 {n} 条 notable 的处置写回 ES',
    writeBackEsUnchanged: '{n} 条在 ES 里已是这个处置，没有重复写入',
    writeBackEsUnchangedOne: '{n} 条在 ES 里已是这个处置，没有重复写入',
    writeBackEsErr: '写回 ES 失败：{err}',
    warnNoChannel: '未配置匹配的值班渠道，未推送（可在「对外通道」里配置飞书目标）',
    errEscalate: '升级推送失败：{err}',
    handoffReceived: '已接收 {n} 条告警',
    handoffReceivedOne: '已接收 {n} 条告警',
    runLoaded: '已载入自动分诊结果：{rule} · {ts}',
    archiveLoaded: '已载入分析记录里的分诊（{ts}）。写回 ES 前先看每组的「ES 当前状态」',
    colEs: 'ES 当前状态',
    esStateLabel: 'ES 当前状态',
    esStateMissing: '{n} 条没读到 ES 状态（已删除，或超出 90 天查询范围）',
    writeBackEsSkippedOpen: '{n} 组还没有处置，没有写回',
    writeBackEsSkippedOpenOne: '{n} 组还没有处置，没有写回',
    writeBackWaitStatuses: '处置或 ES 当前状态还在加载，加载完再写回',
    confirmReopenEsIds: '{n} 条 notable 在 ES 里已经结束（已解决 / 已关闭），或者没能读到它们的状态，这次写回可能会把它们重新打开。继续写回这些吗？',
    confirmReopenEsIdsOne: '{n} 条 notable 在 ES 里已经结束（已解决 / 已关闭），或者没能读到它们的状态，这次写回可能会把它们重新打开。继续写回这些吗？',
    writeBackEsSkippedInvalid: '{n} 条不是 ES notable ID，没有发给 ES',
    writeBackEsSkippedInvalidOne: '{n} 条不是 ES notable ID，没有发给 ES',
    writeBackEsReopenDeclined: '{n} 条在 ES 里已结束，按你的选择没有重新打开',
    writeBackEsReopenDeclinedOne: '{n} 条在 ES 里已结束，按你的选择没有重新打开',
    writeBackNotEs: '这一组的告警不是 ES notable，不能写回',
    writeBackEsSkippedNotEs: '{n} 组的告警不是 ES notable，没有写回',
    writeBackEsSkippedNotEsOne: '{n} 组的告警不是 ES notable，没有写回',
    truncateNote: '收到 {got} 条，超出上限 {max}，仅分诊前 {max} 条。',
    errIndexRequired: '请选择索引',
    errQueryJson: '过滤条件里不能带管道：{err}',
    errRequest: '请求失败',
    promptSaveNote: '给这次分诊加个备注（可选）',
    okSaved: '已保存到服务端（你的账号下）',
    errSave: '保存失败',

    secSubmit: '提交告警',
    switchToEs: '改为从索引拉取',
    fieldIndex: '索引',
    fieldQuery: 'SPL 过滤（可选）',
    fieldWindow: '时间窗',
    unitMin: '分钟',
    advanced: '高级',
    raiseCap: '调高上限',
    fieldMaxAlerts: '最多分诊条数',
    fieldMaxClusters: '送模型评分的聚类上限',
    start: '开始分诊',
    running: '分诊中…',

    secResult: '分诊结果',
    ragUsed: '评分参考了 {n} 篇知识库文档',
    ragUsedOne: '评分参考了 {n} 篇知识库文档',
    degradedFallback: 'AI 评分未完成，以下为按告警数量排序的聚类（未含严重度/建议）。可稍后重试评分。',
    truncatedClusters: '有 {n} 个聚类分组超出单批打分上限（{max}），可在「高级」里调高「送模型评分的聚类上限」后重新提交。',
    truncatedClustersOne: '有 {n} 个聚类分组超出单批打分上限（{max}），可在「高级」里调高「送模型评分的聚类上限」后重新提交。',
    sevMix: '聚类严重度',
    centerClusters: '聚类',
    sevMixEmpty: '这次分诊没有评出严重度',
    saveRun: '保存此次分诊',
    exportCsv: '导出 CSV',
    countAll: '{n} 个聚类，按优先级排序',
    countAllOne: '{n} 个聚类，按优先级排序',
    countFiltered: '{shown} / {total} 个聚类',
    filterBySeverity: '按严重度筛选',
    sevAll: '严重度：全部 {n}',
    sevOption: '{name} {n}',
    filterByStatus: '按处置状态筛选',
    statusAll: '处置：全部',
    noMatchingClusters: '没有符合条件的聚类。',

    kpiTotalLabel: '聚成 {n} 组',
    kpiTotalLabelOne: '聚成 {n} 组',
    kpiTotal: '告警总数',
    kpiScored: '已评分',
    kpiUrgent: '高危及以上',

    likelyFp: '疑似误报',
    notRated: '未评分',
    dispositionLabel: '处置',
    colSeverity: '严重度',
    colIntent: '攻击意图 / 主体',
    colSubject: '主体',
    colCount: '告警数',
    colSpan: '时间跨度',
    colActions: '操作',
    queueTitle: '分诊队列',
    sheetAlerts: '{n} 条告警',
    sheetAlertsOne: '{n} 条告警',
    bulkSelected: '已选 {n} 个聚类',
    bulkSelectedOne: '已选 {n} 个聚类',
    clearSelection: '清除选择',
    recommendation: '处置建议',
    alertIdsLabel: '告警 ID（{n}）',
    showAlertIds: '查看 alert ID 列表（{n}）',
    addToCompareTitle: '加入底部并排对比',
    inCompare: '已加入对比',
    compare: '对比',
    investigateTitle: '围绕该主体拉取上下文做深入调查',
    investigate: '深入调查',
    loadingLine: 'AI 正在分诊… 已运行 {secs}s',
    loadingSlowHint: ' · 聚类较多时偏慢，可减少单批聚类上限',

    secCompare: '并排对比',
    compareHeading: '并排对比 · {n}',
    clearCompare: '清空对比',
    removeFromCompare: '移出对比',

    pastRuns: '历史分诊',
    errLoadRuns: '加载失败',
    loadFailed: '加载失败：{err}',
    noSavedRuns: '还没有保存的分诊',
    noNote: '（无备注）',

    noiseTitle: '降噪建议',
    noiseDesc: '最近 {days} 天，按规则',
    noiseOpen: '看哪些规则在制造噪音',
    noiseLoading: '统计处置结果…',
    noiseEmpty: '窗口内没有已处置的告警 —— 先在分诊 / 告警页标几条误报，这里才有依据。',
    noiseErr: '统计失败：{err}',
    noiseSourceErr: '数据源读取失败：{sources}（统计不完整）',
    noiseColRule: '规则',
    noiseColTotal: '{days} 天总量',
    noiseColFpRate: '误报率',
    noiseColSubjects: '高频主体',
    noiseColActions: '',
    noiseJudged: '已处置 {judged} · 误报 {fp} · 真阳 {tp}',
    noiseNoisy: '噪音',
    noiseSuggest: '建议',
    noiseSuggesting: 'AI 正在分析…',
    noiseNoSuggestions: 'AI 没有给出可执行的建议（规则 SPL 不可读或处置样本太少）。',
    noiseNotSavedSearch: '这条规则不是可读取的 saved search，只能给抑制类建议且无法一键应用。',
    noiseKindThreshold: '调高阈值',
    noiseKindSuppress: '抑制重复告警',
    noiseKindExclude: '排除误报主体',
    noiseEstimate: '预计减少 {n} 条（{before} → {after}，按最近 {days} 天真实数据）',
    noiseEstimateOne: '预计减少 {n} 条（{before} → {after}，按最近 {days} 天真实数据）',
    noiseEstimateUnverified: '无法验证减少量：{reason}',
    noiseRisk: '风险',
    noiseApply: '应用到规则',
    noiseApplied: '已应用到 {rule}',
    noiseRevert: '撤销',
    noiseReverted: '已还原 {rule}',
    noiseApplyErr: '应用失败：{err}',
    noiseCopy: '复制',
    noiseCopied: '已复制',
    closeDetails: '关闭详情',
    copySubject: '复制主体值',
    noiseSuppressLine: 'alert.suppress.fields = {fields} · period = {period}',
  },
  en: {
    clusterAlertsOne: '{n} alert',
    runClustersOne: '{n} cluster',
    clusterAlerts: '{n} alerts',
    runClusters: '{n} clusters',
    title: 'Triage',
    syncScopeStatus: 'Disposition',
    confirmEscalate: 'Marked as escalated. Push it to the on-call channel?',
    okDispatched: 'Pushed to {n} on-call channels',
    okDispatchedOne: 'Pushed to 1 on-call channel',
    writeBackEs: 'Write back to ES',
    writeBackEsOk: 'Wrote the disposition of {n} notables back to ES',
    writeBackEsOkOne: 'Wrote the disposition of 1 notable back to ES',
    writeBackEsUnchanged: '{n} already had this disposition in ES and were left as is',
    writeBackEsUnchangedOne: '1 already had this disposition in ES and was left as is',
    writeBackEsErr: 'Writing back to ES failed: {err}',
    warnNoChannel: 'No matching on-call channel is configured, so nothing was pushed (set one up under Notifications)',
    errEscalate: 'Escalation push failed: {err}',
    handoffReceived: 'Received {n} alerts',
    handoffReceivedOne: 'Received 1 alert',
    runLoaded: 'Loaded auto-triage run: {rule} · {ts}',
    archiveLoaded: 'Loaded the triage run from Investigations ({ts}). Check each cluster’s current ES state before writing back',
    colEs: 'ES state',
    esStateLabel: 'Current ES state',
    esStateMissing: '{n} without an ES state (deleted, or beyond the 90-day lookup)',
    writeBackEsSkippedOpen: '{n} clusters have no disposition yet and were not written back',
    writeBackEsSkippedOpenOne: '1 cluster has no disposition yet and was not written back',
    writeBackWaitStatuses: 'Dispositions or the current ES state are still loading; write back once they are in',
    confirmReopenEsIds: '{n} notables are resolved or closed in ES, or their state could not be read, so this write-back may reopen them. Write these back anyway?',
    confirmReopenEsIdsOne: '1 notable is resolved or closed in ES, or its state could not be read, so this write-back may reopen it. Write it back anyway?',
    writeBackEsSkippedInvalid: '{n} were not ES notable IDs and were not sent to ES',
    writeBackEsSkippedInvalidOne: '1 was not an ES notable ID and was not sent to ES',
    writeBackEsReopenDeclined: '{n} are resolved or closed in ES and were left as they are',
    writeBackEsReopenDeclinedOne: '1 is resolved or closed in ES and was left as it is',
    writeBackNotEs: 'These alerts are not ES notables, so they cannot be written back',
    writeBackEsSkippedNotEs: '{n} clusters are not ES notables and were not written back',
    writeBackEsSkippedNotEsOne: '1 cluster is not an ES notable and was not written back',
    truncateNote: 'Received {got}, over the cap of {max} — triaging the first {max}.',
    errIndexRequired: 'Pick an index',
    errQueryJson: 'The filter cannot contain a pipe: {err}',
    errRequest: 'Request failed',
    promptSaveNote: 'Add a note for this run (optional)',
    okSaved: 'Saved on the server, under your account',
    errSave: 'Save failed',

    secSubmit: 'Submit alerts',
    switchToEs: 'Pull from an index instead',
    fieldIndex: 'Index',
    fieldQuery: 'SPL filter (optional)',
    fieldWindow: 'Time window',
    unitMin: 'min',
    advanced: 'Advanced',
    raiseCap: 'Raise the cap',
    fieldMaxAlerts: 'Maximum alerts',
    fieldMaxClusters: 'Maximum clusters sent to the model',
    start: 'Start triage',
    running: 'Triaging…',

    secResult: 'Triage result',
    ragUsed: 'Scoring used {n} runbook documents',
    ragUsedOne: 'Scoring used 1 runbook document',
    degradedFallback:
      'Scoring did not complete. The clusters below are ordered by alert count only, with no severity or recommendation. You can retry scoring later.',
    truncatedClusters:
      '{n} clusters were over the per-batch scoring cap ({max}). Raise “Maximum clusters sent to the model” under Advanced and submit again.',
    truncatedClustersOne: '1 cluster was over the per-batch scoring cap ({max}). Raise “Maximum clusters sent to the model” under Advanced and submit again.',
    sevMix: 'Cluster severity',
    centerClusters: 'clusters',
    sevMixEmpty: 'This run produced no severities',
    saveRun: 'Save this run',
    exportCsv: 'Export CSV',
    countAll: '{n} clusters, highest priority first',
    countAllOne: '1 cluster',
    countFiltered: '{shown} of {total} clusters',
    filterBySeverity: 'Filter by severity',
    sevAll: 'Severity: all {n}',
    sevOption: '{name} {n}',
    filterByStatus: 'Filter by disposition',
    statusAll: 'Disposition: all',
    noMatchingClusters: 'No cluster matches.',

    kpiTotalLabel: 'in {n} clusters',
    kpiTotalLabelOne: 'in 1 cluster',
    kpiTotal: 'Alerts',
    kpiScored: 'Scored',
    kpiUrgent: 'High and above',

    likelyFp: 'Likely false positive',
    notRated: 'Not rated',
    dispositionLabel: 'Disposition',
    colSeverity: 'Severity',
    colIntent: 'Attack intent / subject',
    colSubject: 'Subject',
    colCount: 'Alerts',
    colSpan: 'Time span',
    colActions: 'Actions',
    queueTitle: 'Triage queue',
    sheetAlerts: '{n} alerts',
    sheetAlertsOne: '1 alert',
    bulkSelected: '{n} clusters selected',
    bulkSelectedOne: '1 cluster selected',
    clearSelection: 'Clear selection',
    recommendation: 'Recommendation',
    alertIdsLabel: 'Alert IDs ({n})',
    showAlertIds: 'Show alert IDs ({n})',
    addToCompareTitle: 'Add to the side-by-side comparison below',
    inCompare: 'In comparison',
    compare: 'Compare',
    investigateTitle: 'Pull context around this subject and investigate',
    investigate: 'Investigate',
    loadingLine: 'Triaging… {secs}s elapsed',
    loadingSlowHint: ' · many clusters run slower; lower the per-batch cluster cap',

    secCompare: 'Side-by-side comparison',
    compareHeading: 'Side by side · {n}',
    clearCompare: 'Clear',
    removeFromCompare: 'Remove from the comparison',

    pastRuns: 'Past runs',
    errLoadRuns: 'Could not load',
    loadFailed: 'Could not load: {err}',
    noSavedRuns: 'No saved runs yet',
    noNote: '(no note)',

    noiseTitle: 'Noise reduction',
    noiseDesc: 'Last {days} days, per rule',
    noiseOpen: 'See which rules are noisy',
    noiseLoading: 'Folding dispositions…',
    noiseEmpty: 'No dispositioned alerts in the window — mark a few false positives on the triage / alerts page first.',
    noiseErr: 'Could not compute: {err}',
    noiseSourceErr: 'Some sources failed to load: {sources} (stats incomplete)',
    noiseColRule: 'Rule',
    noiseColTotal: '{days}-day volume',
    noiseColFpRate: 'FP rate',
    noiseColSubjects: 'Top subjects',
    noiseColActions: '',
    noiseJudged: 'judged {judged} · FP {fp} · TP {tp}',
    noiseNoisy: 'noisy',
    noiseSuggest: 'Suggest',
    noiseSuggesting: 'AI is analysing…',
    noiseNoSuggestions: 'The AI returned no actionable suggestion (rule SPL unreadable or too few dispositions).',
    noiseNotSavedSearch: 'This rule is not a readable saved search: only suppression suggestions, and none can be applied here.',
    noiseKindThreshold: 'Raise threshold',
    noiseKindSuppress: 'Suppress repeats',
    noiseKindExclude: 'Exclude FP subjects',
    noiseEstimate: 'Expected reduction: {n} alerts ({before} → {after}, measured over the last {days} days)',
    noiseEstimateOne: 'Expected reduction: 1 alert ({before} → {after}, measured over the last {days} days)',
    noiseEstimateUnverified: 'Reduction could not be verified: {reason}',
    noiseRisk: 'Risk',
    noiseApply: 'Apply to rule',
    noiseApplied: 'Applied to {rule}',
    noiseRevert: 'Revert',
    noiseReverted: 'Reverted {rule}',
    noiseApplyErr: 'Apply failed: {err}',
    noiseCopy: 'Copy',
    noiseCopied: 'Copied',
    closeDetails: 'Close details',
    copySubject: 'Copy subject value',
    noiseSuppressLine: 'alert.suppress.fields = {fields} · period = {period}',
  },
} satisfies Bundle<TriageKey>
