// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 基线巡检页。判定名（通过 / 不合规 / …）不在这里，它在 `common.ts` —— 表格、
    环图、筛选下拉三处共用，见 `components/baseline/verdictStyle.ts`。 */
export type BaselineKey =
  | 'title'
  | 'runNow'
  | 'running'
  | 'errLoad'
  | 'errRun'
  | 'tabResults'
  | 'tabRules'
  | 'tabRuns'
  | 'fieldMapCheck'
  | 'fieldMapHost'
  | 'fieldMapHostSource'
  | 'fieldMapSource'
  | 'secSummary'
  | 'secTrend'
  | 'trendTitle'
  | 'unitScore'
  | 'trendEmpty'
  | 'verdictMix'
  | 'unitResults'
  | 'verdictMixEmpty'
  | 'secFilter'
  | 'filterByVerdict'
  | 'verdictAll'
  | 'countHostsResults'
  | 'secResults'
  | 'secHostScores'
  | 'hostScoresTitle'
  | 'hostScoresDesc'
  | 'hostScoreMeta'
  | 'notScored'
  | 'kpiScoreLabel'
  | 'kpiScore'
  | 'kpiPassLabel'
  | 'kpiPassLabelOne'
  | 'kpiPass'
  | 'kpiFail'
  | 'kpiOtherLabel'
  | 'kpiOther'
  | 'onboardIntro'
  | 'onboardShow'
  | 'onboardHide'
  | 'onboardStep1'
  | 'onboardStep1Body'
  | 'onboardStep2'
  | 'onboardStep2Body'
  | 'onboardStep3'
  | 'onboardStep3Body'
  | 'onboardStep4'
  | 'onboardStep4Body'
  | 'onboardHint'
  // 结果表
  | 'colHost'
  | 'colRule'
  | 'colCategory'
  | 'colSeverity'
  | 'colVerdict'
  | 'colActual'
  | 'fieldExpected'
  | 'fieldActual'
  | 'fieldRemediation'
  | 'fieldStandardRefs'
  // 规则库
  | 'errLoadRules'
  | 'errDelete'
  | 'rulesCountFiltered'
  | 'rulesCountAll'
  | 'rulesCountAllOne'
  | 'rulesFilterPlaceholder'
  | 'rulesFilterAria'
  | 'newRule'
  | 'colRuleId'
  | 'colTitle'
  | 'colPlatform'
  | 'colJudgeOp'
  | 'colEnabled'
  | 'colSource'
  | 'colActions'
  | 'ruleEnabled'
  | 'ruleDisabled'
  | 'srcCustom'
  | 'srcBuiltin'
  | 'confirmDelete'
  | 'rulesEmpty'
  | 'importDefaults'
  | 'importDefaultsPartial'
  | 'importDefaultsDone'
  | 'errRuleIdRequired'
  | 'errRuleIdFormat'
  | 'platformAny'
  | 'errTitleRequired'
  | 'errNeedsField'
  | 'errNeedsExpected'
  | 'errNeedsQuery'
  | 'errSave'
  | 'dlgCreateRule'
  | 'dlgEditRule'
  | 'fieldRuleId'
  | 'fieldTitle'
  | 'fieldPlatform'
  | 'fieldJudgeOp'
  | 'fieldJudgeField'
  | 'fieldExpectedInput'
  | 'fieldOnMissing'
  | 'fieldCollectQuery'
  | 'fieldRemediationTpl'
  | 'fieldStandardRefsInput'
  | 'enableThisRule'
  | 'titlePlaceholder'
  | 'remediationPlaceholder'
  | 'standardRefsPlaceholder'
  // 历史轮次
  | 'errLoadRuns'
  | 'errLoadResults'
  | 'backToRuns'
  | 'runSummary'
  | 'colFinishedAt'
  | 'colRunId'
  | 'colScore'
  | 'colPassFail'
  | 'colHostsRules'
  | 'runsEmpty'
  | 'openRunAria'
  | 'rowDetailAria'

export const baselineCopy = {
  zh: {
    title: '基线巡检',
    runNow: '立即巡检',
    running: '巡检中…',
    errLoad: '加载失败',
    errRun: '巡检失败',
    tabResults: '巡检结果',
    tabRules: '规则库',
    tabRuns: '历史轮次',

    fieldMapCheck: '字段映射自检',
    fieldMapHost: '主机字段',
    fieldMapHostSource: '主机枚举',
    fieldMapSource: '来源',

    secSummary: '本轮概览',
    secTrend: '评分趋势与判定分布',
    trendTitle: '历次合规评分',
    unitScore: '分',
    trendEmpty: '只有这一轮，再巡检一次就有趋势了',
    verdictMix: '判定分布',
    unitResults: '条',
    verdictMixEmpty: '这一轮没有判定结果',

    secFilter: '结果筛选',
    filterByVerdict: '按判定筛选',
    verdictAll: '判定：全部',
    countHostsResults: '{hosts} 台主机 · {results} 条结果',
    secResults: '巡检结果',
    secHostScores: '单机合规评分',
    hostScoresTitle: '单机合规评分',
    hostScoresDesc: '分母只算通过和不合规',
    hostScoreMeta: '通过 {pass} · 不合规 {fail}',
    notScored: '未评估',

    kpiScoreLabel: '{hosts} 台主机 × {rules} 条规则',
    kpiScore: '合规评分',
    kpiPassLabel: '共 {n} 条可判定',
    kpiPassLabelOne: '共 {n} 条可判定',
    kpiPass: '通过',
    kpiFail: '不合规',
    kpiOtherLabel: '都不计入评分',
    kpiOther: '待人工 / 异常',

    onboardIntro: '尚无巡检记录。先导入规则，再点「立即巡检」。',
    onboardShow: '查看接入步骤',
    onboardHide: '收起接入步骤',
    onboardStep1: '1 · 导规则',
    onboardStep1Body: '到「规则库」tab 点「导入内置 CIS 规则包」，或新建自己的规则（采集查询写成 tstats / search over CIM Endpoint 的 SPL）。',
    onboardStep2: '2 · 核对主机字段',
    onboardStep2Body: ' 两个环境变量可覆盖主机字段与主机枚举 SPL；默认取 CIM 的 dest。首次检查跑完后，结果计数旁的问号里会显示当前生效值。',
    onboardStep3: '3 · 接入端点数据',
    onboardStep3Body:
      '用 Splunk Add-on for Unix and Linux / Windows TA（或 osquery TA）把主机配置态采进来，并映射到 CIM Endpoint / Change 数据模型；规则的采集 SPL 查的就是它们。',
    onboardStep4: '4 · 巡检',
    onboardStep4Body: '数据就位后回到本页点「立即巡检」，即按规则逐主机判定合规；也可在 copilot.conf [baseline] 开每日定时。',
    onboardHint: '提示：客户的 TA 常用别的主机字段（host / ComputerName），不一致时按第 2 步覆盖。',

    colHost: '主机',
    colRule: '规则',
    colCategory: '类别',
    colSeverity: '严重度',
    colVerdict: '判定',
    colActual: '实际观测',
    fieldExpected: '期望值',
    fieldActual: '实际观测',
    fieldRemediation: '整改建议',
    fieldStandardRefs: '标准引用：',

    errLoadRules: '加载规则库失败',
    errDelete: '删除失败',
    rulesCountFiltered: '{shown} / {total} 条规则',
    rulesCountAll: '共 {n} 条规则',
    rulesCountAllOne: '共 {n} 条规则',
    rulesFilterPlaceholder: '按 ID、标题、类别过滤',
    rulesFilterAria: '过滤规则',
    newRule: '新建规则',
    colRuleId: '规则 ID',
    colTitle: '标题',
    colPlatform: '平台',
    colJudgeOp: '判定算子',
    colEnabled: '启用',
    colSource: '来源',
    colActions: '操作',
    ruleEnabled: '启用',
    ruleDisabled: '停用',
    srcCustom: '自定义',
    srcBuiltin: '内置',
    confirmDelete: '确认删除？',
    rulesEmpty: '规则库为空。点「导入内置 CIS 规则包」或「新建规则」添加第一条。',
    importDefaults: '导入内置 CIS 规则包',
    importDefaultsPartial: '已导入 {ok} 条，{bad} 条校验未通过',
    importDefaultsDone: '已导入 {n} 条内置规则',
    errRuleIdRequired: '请填写规则 ID',
    errRuleIdFormat: '规则 ID 需 3–64 个字符，只能用字母、数字和 . _ -',
    errTitleRequired: '请填写标题',
    errNeedsField: '算子 {op} 需要 judge.field',
    errNeedsExpected: '算子 {op} 需要 judge.expected',
    errNeedsQuery: '算子 {op} 需要 collect.query',
    errSave: '保存失败',
    dlgCreateRule: '新建规则',
    dlgEditRule: '编辑规则',
    fieldRuleId: '规则 ID',
    fieldTitle: '标题',
    fieldPlatform: '平台',
    platformAny: '通用',
    fieldJudgeOp: '判定算子',
    fieldJudgeField: '判定字段（judge.field）',
    fieldExpectedInput: '期望值（judge.expected）',
    fieldOnMissing: '字段缺失时判定（judge.on_missing）',
    fieldCollectQuery: '采集查询（SPL，over CIM Endpoint）',
    fieldRemediationTpl: '整改模板',
    fieldStandardRefsInput: '标准引用（逗号分隔）',
    enableThisRule: '启用该规则',
    titlePlaceholder: '禁止 root 直接 SSH 登录',
    remediationPlaceholder: '编辑 /etc/ssh/sshd_config，设置 PermitRootLogin no',
    standardRefsPlaceholder: '等保2.0-8.1.4.2, CIS-5.4.1',

    errLoadRuns: '加载历史轮次失败',
    errLoadResults: '加载结果失败',
    backToRuns: '返回轮次列表',
    runSummary: '评分 {score} · 通过 {pass} · 不合规 {fail} · {results} 条结果',
    colFinishedAt: '完成时间',
    colRunId: '轮次 ID',
    colScore: '评分',
    colPassFail: '通过 / 不合规',
    colHostsRules: '主机 × 规则',
    runsEmpty: '尚无历史轮次。',
    openRunAria: '打开轮次 {id}',
    rowDetailAria: '{rule} @ {host} 详情',
  },
  en: {
    title: 'Baseline checks',
    runNow: 'Run now',
    running: 'Running…',
    errLoad: 'Could not load',
    errRun: 'Run failed',
    tabResults: 'Results',
    tabRules: 'Rules',
    tabRuns: 'History',

    fieldMapCheck: 'Field mapping check',
    fieldMapHost: 'host field',
    fieldMapHostSource: 'host enumeration',
    fieldMapSource: 'source',

    secSummary: 'This run',
    secTrend: 'Score trend and verdict mix',
    trendTitle: 'Compliance score over time',
    unitScore: 'points',
    trendEmpty: 'Only one run so far — run it again for a trend',
    verdictMix: 'Verdict mix',
    unitResults: 'results',
    verdictMixEmpty: 'This run produced no verdicts',

    secFilter: 'Filter results',
    filterByVerdict: 'Filter by verdict',
    verdictAll: 'Verdict: all',
    countHostsResults: '{hosts} hosts · {results} results',
    secResults: 'Results',
    secHostScores: 'Per-host compliance',
    hostScoresTitle: 'Per-host compliance',
    hostScoresDesc: 'Only pass and fail count toward the denominator',
    hostScoreMeta: '{pass} pass · {fail} fail',
    notScored: 'Not scored',

    kpiScoreLabel: '{hosts} hosts × {rules} rules',
    kpiScore: 'Compliance score',
    kpiPassLabel: '{n} decidable results',
    kpiPassLabelOne: '1 decidable result',
    kpiPass: 'Pass',
    kpiFail: 'Fail',
    kpiOtherLabel: 'Neither counts toward the score',
    kpiOther: 'Manual review / error',

    onboardIntro: 'No runs yet. Load rules, then Run now.',
    onboardShow: 'Show the setup steps',
    onboardHide: 'Hide the setup steps',
    onboardStep1: '1 · Load the rules',
    onboardStep1Body: 'Open the Rules tab and press "Import built-in CIS pack", or add your own (the collection query is SPL over CIM Endpoint — tstats / search).',
    onboardStep2: '2 · Check the host field',
    onboardStep2Body: ' override the host field and the host-enumeration SPL; the default is CIM dest. After the first check runs, the effective values appear in the ? next to the result count.',
    onboardStep3: '3 · Ship endpoint data',
    onboardStep3Body:
      'Collect host configuration state with the Splunk Add-on for Unix and Linux / Windows (or an osquery TA) and map it to the CIM Endpoint / Change data models; the rules’ collection SPL reads those.',
    onboardStep4: '4 · Run it',
    onboardStep4Body: 'With the data in place, come back here and press Run now; a daily schedule can be enabled in copilot.conf [baseline].',
    onboardHint:
      'Note: a customer TA often uses a different host field (host / ComputerName) — override it as in step 2.',

    colHost: 'Host',
    colRule: 'Rule',
    colCategory: 'Category',
    colSeverity: 'Severity',
    colVerdict: 'Verdict',
    colActual: 'Observed',
    fieldExpected: 'Expected',
    fieldActual: 'Observed',
    fieldRemediation: 'Remediation',
    fieldStandardRefs: 'Standards: ',

    errLoadRules: 'Could not load the rule library',
    errDelete: 'Delete failed',
    rulesCountFiltered: '{shown} / {total} rules',
    rulesCountAll: '{n} rules',
    rulesCountAllOne: '1 rule',
    rulesFilterPlaceholder: 'Filter by ID, title or category',
    rulesFilterAria: 'Filter rules',
    newRule: 'New rule',
    colRuleId: 'Rule ID',
    colTitle: 'Title',
    colPlatform: 'Platform',
    colJudgeOp: 'Judge operator',
    colEnabled: 'Enabled',
    colSource: 'Source',
    colActions: 'Actions',
    ruleEnabled: 'on',
    ruleDisabled: 'off',
    srcCustom: 'custom',
    srcBuiltin: 'built-in',
    confirmDelete: 'Delete?',
    rulesEmpty: 'The rule library is empty. Import the built-in CIS pack or add the first rule.',
    importDefaults: 'Import built-in CIS pack',
    importDefaultsPartial: 'Imported {ok}, {bad} failed validation',
    importDefaultsDone: 'Imported {n} built-in rules',
    errRuleIdRequired: 'Enter a rule ID',
    errRuleIdFormat: 'Use 3–64 characters for the rule ID: letters, digits, . _ - only',
    errTitleRequired: 'Enter a title',
    errNeedsField: 'Operator {op} needs judge.field',
    errNeedsExpected: 'Operator {op} needs judge.expected',
    errNeedsQuery: 'Operator {op} needs collect.query',
    errSave: 'Save failed',
    dlgCreateRule: 'New rule',
    dlgEditRule: 'Edit rule',
    fieldRuleId: 'Rule ID',
    fieldTitle: 'Title',
    fieldPlatform: 'Platform',
    platformAny: 'Any',
    fieldJudgeOp: 'Judge operator',
    fieldJudgeField: 'Judged field (judge.field)',
    fieldExpectedInput: 'Expected value (judge.expected)',
    fieldOnMissing: 'Verdict when the field is missing (judge.on_missing)',
    fieldCollectQuery: 'Collection query (SPL over CIM Endpoint)',
    fieldRemediationTpl: 'Remediation template',
    fieldStandardRefsInput: 'Standard references (comma-separated)',
    enableThisRule: 'Enable this rule',
    titlePlaceholder: 'Disallow direct root SSH login',
    remediationPlaceholder: 'Edit /etc/ssh/sshd_config and set PermitRootLogin no',
    standardRefsPlaceholder: 'CIS-5.4.1, ISO27001-A.9.2.3',

    errLoadRuns: 'Could not load the run history',
    errLoadResults: 'Could not load the results',
    backToRuns: 'Back to the run list',
    runSummary: 'Score {score} · {pass} pass · {fail} fail · {results} results',
    colFinishedAt: 'Finished',
    colRunId: 'Run ID',
    colScore: 'Score',
    colPassFail: 'Pass / fail',
    colHostsRules: 'Hosts × rules',
    runsEmpty: 'No runs yet.',
    openRunAria: 'Open run {id}',
    rowDetailAria: 'Details for {rule} on {host}',
  },
} satisfies Bundle<BaselineKey>
