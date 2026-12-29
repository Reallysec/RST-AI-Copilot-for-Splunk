// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 平台健康（平台体检）页。样板见 `shell.ts` 开头。 */
export type PlatformKey =
  | 'title'
  | 'descDone'
  | 'verdictOk'
  | 'verdictWarn'
  | 'verdictFail'
  | 'verdictUnknown'
  | 'groupTodo'
  | 'groupOk'
  | 'groupUnknown'
  | 'errCheckup'
  | 'errInterpret'
  | 'aiRead'
  | 'aiReading'
  | 'recheck'
  | 'runCheckup'
  | 'checking'
  | 'secOverview'
  | 'secAiRead'
  | 'secChecks'
  | 'kpiOkLabel'
  | 'kpiOkLabelOne'
  | 'kpiOk'
  | 'kpiTodoLabel'
  | 'kpiTodo'
  | 'kpiUnknownLabel'
  | 'kpiUnknown'
  | 'checkingCluster'
  | 'aiRagUsed'
  | 'aiRagUsedOne'
  | 'aiDegraded'
  | 'aiThinking'
  | 'aiDig'
  | 'aiDigging'
  | 'aiTrace'
  | 'aiTraceOne'
  | 'tabCheckup'
  | 'tabPerf'
  | 'perfKpiTotal'
  | 'perfKpiTotalLabel'
  | 'perfKpiSkip'
  | 'perfKpiSkipLabel'
  | 'perfKpiTop'
  | 'perfKpiTopLabel'
  | 'perfColSpl'
  | 'perfColRuns'
  | 'perfColTotal'
  | 'perfColEff'
  | 'perfColSaved'
  | 'perfOptimize'
  | 'perfOptimizing'
  | 'perfEmpty'
  | 'perfErrLoad'
  | 'perfErrAdvise'
  | 'perfAdhoc'
  | 'perfGain'
  | 'perfGainNone'
  | 'perfGainLow'
  | 'perfGainMedium'
  | 'perfGainHigh'
  | 'perfVerified'
  | 'perfVerifiedEqual'
  | 'perfVerifiedDiff'
  | 'perfVerifiedFail'
  | 'perfNoChange'
  | 'perfApply'
  | 'perfApplied'
  | 'perfRevert'
  | 'perfReverted'
  | 'perfCopy'
  | 'perfCopied'
  | 'perfRisks'
  | 'perfWhy'
  | 'perfSummary'
  | 'tabTroubleshoot'
  | 'tsFlowData'
  | 'tsFlowAlert'
  | 'tsFlowSlow'
  | 'tsIndex'
  | 'tsIndexPick'
  | 'tsHost'
  | 'tsAlert'
  | 'tsSlow'
  | 'tsRun'
  | 'tsAction'
  | 'tsRunning'
  | 'tsErr'

export const platformCopy = {
  zh: {
    title: '平台健康',
    descDone: '体检于 {time}',

    verdictOk: '正常',
    verdictWarn: '注意',
    verdictFail: '异常',
    verdictUnknown: '查不了',


    groupTodo: '需处理',
    groupOk: '通过',
    groupUnknown: '查不了',

    errCheckup: '体检失败',
    errInterpret: '解读失败',
    aiRead: 'AI 解读',
    aiReading: '解读中…',
    aiDig: '深入查证',
    aiDigging: '查证中…',
    aiTrace: '查证过程 · {n} 步',
    aiTraceOne: '查证过程 · {n} 步',
    recheck: '重新体检',
    runCheckup: '开始体检',
    checking: '体检中…',

    secOverview: '体检概览',
    secAiRead: 'AI 解读',
    secChecks: '检查项明细',

    kpiOkLabel: '共 {n} 项',
    kpiOkLabelOne: '共 {n} 项',
    kpiOk: '通过',
    kpiTodoLabel: '异常 {fail} · 注意 {warn}',
    kpiTodo: '需处理',
    kpiUnknownLabel: '权限不足、端点不存在或许可不提供',
    kpiUnknown: '查不了',

    checkingCluster: '正在检查 Splunk…',

    aiRagUsed: '· 参考了知识库 {n} 段',
    aiRagUsedOne: '· 参考了知识库 {n} 段',
    aiDegraded: '模型未返回可用结果，以下按检查项本身排序',
    aiThinking: '正在把这几项串起来看…',

    tabCheckup: '体检',
    tabPerf: '搜索性能',
    perfKpiTotal: '搜索总耗时',
    perfKpiTotalLabel: '最近 {days} 天，Top {n} 条',
    perfKpiSkip: '调度跳过率',
    perfKpiSkipLabel: '{skipped} / {total} 次调度',
    perfKpiTop: '最慢一条',
    perfKpiTopLabel: '单次最长 {s} 秒 · {runs} 次',
    perfColSpl: '搜索',
    perfColRuns: '次数',
    perfColTotal: '总耗时',
    perfColEff: '扫描效率',
    perfColSaved: '来源',
    perfOptimize: '优化',
    perfOptimizing: '分析中…',
    perfEmpty: '最近 {days} 天 _audit 里没有可分析的搜索。',
    perfErrLoad: '读取慢搜索失败',
    perfErrAdvise: '生成改写失败',
    perfAdhoc: '临时搜索',
    perfGain: '预期收益',
    perfGainNone: '无',
    perfGainLow: '低',
    perfGainMedium: '中',
    perfGainHigh: '高',
    perfVerified: '试跑校验（{window}）',
    perfVerifiedEqual: '原 SPL {a} 条 = 改写 {b} 条，结果一致',
    perfVerifiedDiff: '原 SPL {a} 条 ≠ 改写 {b} 条，语义有变，应用前请确认',
    perfVerifiedFail: '改写试跑失败：{error}',
    perfNoChange: '看不出值得改的地方，保留原 SPL。',
    perfApply: '应用到 saved search',
    perfApplied: '已写入「{name}」，原 SPL 已备份',
    perfRevert: '回滚',
    perfReverted: '已还原「{name}」',
    perfCopy: '复制改写',
    perfCopied: '已复制',
    perfRisks: '风险',
    perfWhy: '改了什么',
    perfSummary: '这条搜索在做什么',
    tabTroubleshoot: '排错',
    tsFlowData: '数据没进来',
    tsFlowAlert: '告警不触发',
    tsFlowSlow: '搜索慢',
    tsIndex: '索引',
    tsIndexPick: '选择索引',
    tsHost: '主机（可选）',
    tsAlert: '告警名称',
    tsSlow: '搜索名称或 SPL',
    tsRun: '开始排查',
    tsAction: '排查',
    tsRunning: '排查中…',
    tsErr: '排查失败',
  },
  en: {
    title: 'Platform health',
    descDone: 'Checked {time}',

    verdictOk: 'OK',
    verdictWarn: 'Watch',
    verdictFail: 'Failing',
    verdictUnknown: 'Unavailable',


    groupTodo: 'To do',
    groupOk: 'Passing',
    groupUnknown: 'Unavailable',

    errCheckup: 'Checkup failed',
    errInterpret: 'Could not interpret',
    aiRead: 'AI read',
    aiReading: 'Reading…',
    aiDig: 'Dig deeper',
    aiDigging: 'Searching…',
    aiTrace: 'How it checked · {n} steps',
    aiTraceOne: 'How it checked · 1 step',
    recheck: 'Run again',
    runCheckup: 'Run checkup',
    checking: 'Checking…',

    secOverview: 'Checkup overview',
    secAiRead: 'AI read',
    secChecks: 'Checks',

    kpiOkLabel: '{n} checks in total',
    kpiOkLabelOne: '1 check in total',
    kpiOk: 'Passing',
    kpiTodoLabel: '{fail} failing · {warn} to watch',
    kpiTodo: 'To do',
    kpiUnknownLabel: 'Insufficient capability, endpoint missing, or not in this licence',
    kpiUnknown: 'Unavailable',

    checkingCluster: 'Checking Splunk…',

    aiRagUsed: '· used {n} runbook passages',
    aiRagUsedOne: '· used 1 runbook passage',
    aiDegraded: 'The model returned nothing usable; ordered by the checks themselves',
    aiThinking: 'Reading these together…',

    tabCheckup: 'Check-up',
    tabPerf: 'Search performance',
    perfKpiTotal: 'Total search time',
    perfKpiTotalLabel: 'last {days} days, top {n}',
    perfKpiSkip: 'Scheduler skip ratio',
    perfKpiSkipLabel: '{skipped} / {total} scheduled runs',
    perfKpiTop: 'Slowest search',
    perfKpiTopLabel: 'slowest run {s} s · {runs} runs',
    perfColSpl: 'Search',
    perfColRuns: 'Runs',
    perfColTotal: 'Total',
    perfColEff: 'Scan efficiency',
    perfColSaved: 'Source',
    perfOptimize: 'Optimize',
    perfOptimizing: 'Analyzing…',
    perfEmpty: 'No searches to analyze in _audit for the last {days} days.',
    perfErrLoad: 'Could not read slow searches',
    perfErrAdvise: 'Could not generate a rewrite',
    perfAdhoc: 'ad-hoc',
    perfGain: 'Expected gain',
    perfGainNone: 'none',
    perfGainLow: 'low',
    perfGainMedium: 'medium',
    perfGainHigh: 'high',
    perfVerified: 'Dry run ({window})',
    perfVerifiedEqual: 'original {a} rows = rewrite {b} rows, results match',
    perfVerifiedDiff: 'original {a} rows ≠ rewrite {b} rows — semantics changed, check before applying',
    perfVerifiedFail: 'Rewrite failed to run: {error}',
    perfNoChange: 'Nothing worth changing; keeping the original SPL.',
    perfApply: 'Apply to saved search',
    perfApplied: 'Written to "{name}"; the previous SPL is backed up',
    perfRevert: 'Revert',
    perfReverted: 'Restored "{name}"',
    perfCopy: 'Copy rewrite',
    perfCopied: 'Copied',
    perfRisks: 'Risks',
    perfWhy: 'What changed',
    perfSummary: 'What this search does',
    tabTroubleshoot: 'Troubleshoot',
    tsFlowData: 'Data not arriving',
    tsFlowAlert: 'Alert not firing',
    tsFlowSlow: 'Slow search',
    tsIndex: 'Index',
    tsIndexPick: 'Select an index',
    tsHost: 'Host (optional)',
    tsAlert: 'Alert name',
    tsSlow: 'Search name or SPL',
    tsRun: 'Find the cause',
    tsAction: 'Troubleshoot',
    tsRunning: 'Checking…',
    tsErr: 'Troubleshooting failed',
  },
} satisfies Bundle<PlatformKey>
