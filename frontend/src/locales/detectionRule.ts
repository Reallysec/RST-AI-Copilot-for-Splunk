// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 检测规则页。样板见 `shell.ts` 开头。 */
export type DetectionRuleKey =
  | 'title'
  | 'handoffNote'
  | 'errGenerate'
  | 'okSaved'
  | 'errSave'
  | 'secIntent'
  | 'secResult'
  | 'advanced'
  | 'moreActions'
  | 'deployHint'
  | 'fieldIndex'
  | 'fieldIntent'
  | 'intentPlaceholder'
  | 'fieldRuleType'
  | 'ruleTypeAuto'
  | 'ruleTypeScheduled'
  | 'ruleTypeCorrelation'
  | 'generate'
  | 'generating'
  | 'examples'
  | 'ex1'
  | 'ex1q'
  | 'ex2'
  | 'ex2q'
  | 'ex3'
  | 'ex3q'
  | 'savedRules'
  | 'errLoadSaved'
  | 'errDeleteSaved'
  | 'confirmDelete'
  | 'loadFailed'
  | 'noSavedRules'
  | 'untitled'
  | 'cardRuleTitle'
  | 'confidence'
  | 'labelTags'
  | 'labelSpl'
  | 'labelStanza'
  | 'metaCron'
  | 'metaWindow'
  | 'metaTrigger'
  | 'metaNotable'
  | 'showFullJson'
  | 'copyJson'
  | 'exportConf'
  | 'exportConfTitle'
  | 'saveRule'
  | 'saveRuleTitle'
  | 'verifyInSearch'
  | 'deployDraft'
  | 'deployDraftTitle'
  | 'deployedOk'
  | 'deployedUpdated'
  | 'deployedNoEs'
  | 'errDeploy'
  | 'enabledTitle'
  | 'refusalTitle'
  | 'suggestLabel'
  | 'suggestBody'
  | 'deployedTitle'
  | 'deployedEmpty'
  | 'running'
  | 'paused'
  | 'enable'
  | 'disable'
  | 'confirmDeleteDeployed'
  | 'errDeployed'
  | 'editSpl'
  | 'editCron'
  | 'editSeverity'
  | 'tabGenerate'
  | 'tabMitre'
  | 'mitreCoverage'
  | 'mitreCoverageHint'
  | 'mitreWeakest'
  | 'mitreOnlyOwn'
  | 'mitreOnlyEnabled'
  | 'mitreLoadFailed'
  | 'mitreNoRules'
  | 'mitreClickToGenerate'
  | 'mitreRulesTitle'
  | 'mitreEnabled'
  | 'mitrePaused'
  | 'mitreGapIntent'
  | 'mitreScanned'
  | 'mitreLegend'
  | 'mitreGapNote'

export const detectionRuleCopy = {
  zh: {
    title: '检测规则',
    handoffNote: '已带入查询意图，可按需调整。',
    errGenerate: '生成失败',
    okSaved: '已存入你的规则库',
    errSave: '保存失败',
    secIntent: '检测意图',
    secResult: '生成结果',
    advanced: '高级',
    moreActions: '更多操作',
    deployHint: '保持 enableSched=0，先观察几个调度周期的命中量，再在下方「已部署规则」里启用。',
    fieldIndex: '索引 / 来源类型',
    fieldIntent: '检测意图',
    intentPlaceholder: '例如：5 分钟内同一 src_ip 登录失败 5 次以上就告警',
    fieldRuleType: '规则类型',
    ruleTypeAuto: '规则类型：自动',
    ruleTypeScheduled: 'scheduled_search（核心 Splunk）',
    ruleTypeCorrelation: 'correlation（ES notable）',
    generate: '生成规则',
    generating: '生成中…',
    examples: '示例',
    ex1: '登录失败超过 5 次的源 IP，5 分钟内',
    ex1q: '当同一 src_ip 在 5 分钟内 sshd 登录失败（Failed password）出现 ≥ 5 次时告警',
    ex2: '检测 user_agent 包含 sqlmap 或 nikto 的请求',
    ex2q: '检测 http_user_agent 包含 sqlmap 或 nikto 等扫描器关键字的 Web 请求',
    ex3: '进程创建后 10 秒内出现外联连接',
    ex3q: '当主机上 EventCode=4688 进程创建之后 10 秒内出现到外网的 network 连接，按 host 关联',
    savedRules: '已生成规则',
    errLoadSaved: '加载失败',
    errDeleteSaved: '删除失败',
    confirmDelete: '删除已保存的规则「{name}」？此操作不可撤销。',
    loadFailed: '加载失败：{err}',
    noSavedRules: '还没有保存的规则',
    untitled: '(未命名)',
    cardRuleTitle: '生成的检测规则',
    confidence: '置信度 {level}',
    labelTags: 'MITRE ATT&CK',
    labelSpl: '检测 SPL',
    labelStanza: 'savedsearches.conf stanza',
    metaCron: '调度',
    metaWindow: '时间窗',
    metaTrigger: '触发',
    metaNotable: 'notable',
    showFullJson: '查看完整规则 JSON',
    copyJson: '复制 JSON',
    exportConf: '导出 .conf',
    exportConfTitle: '导出为 savedsearches.conf stanza，复核后放到 $SPLUNK_HOME/etc/apps/<app>/local/ 并 reload',
    saveRule: '存为规则',
    saveRuleTitle: '存入你的规则库，稍后可加载回填或再次导出',
    verifyInSearch: '在 Splunk Search 验证',
    deployDraft: '部署为草稿',
    deployDraftTitle: '写入本应用的 savedsearches.conf，默认不调度，管理员复核后启用',
    deployedOk: '已部署「{name}」（草稿，默认未启用调度）',
    deployedUpdated: '已更新「{name}」（草稿，默认未启用调度）',
    deployedNoEs: '这台 Splunk 没有安装 Enterprise Security，规则按普通告警部署，不会产生 notable。',
    errDeploy: '部署失败',
    enabledTitle: '运维 review 后再手动启用',
    refusalTitle: '模型选择拒答',
    suggestLabel: '建议：',
    suggestBody:
      '重新组织问题，明确触发条件、时间窗与字段名（例如 src_ip / EventCode），或用上方示例作为模板。',
    deployedTitle: '已部署规则',
    tabGenerate: '生成规则',
    tabMitre: 'ATT&CK 覆盖',
    mitreCoverage: '技术覆盖',
    mitreCoverageHint: '{covered} / {total} 个技术至少有一条规则 · 扫描了 {n} 条 saved search',
    mitreWeakest: '最弱战术',
    mitreOnlyOwn: '只看本 App 的规则',
    mitreOnlyEnabled: '只看已启用',
    mitreLoadFailed: '覆盖数据加载失败',
    mitreNoRules: '没有规则覆盖',
    mitreClickToGenerate: '点击为这个技术生成规则',
    mitreRulesTitle: '规则',
    mitreEnabled: '运行中',
    mitrePaused: '未调度',
    mitreGapIntent: '检测 {id} {name}',
    mitreScanned: 'ATT&CK {version}',
    mitreLegend: '规则数：0 / 1 / 2 / 3+',
    mitreGapNote: '已从 ATT&CK 覆盖图带入技术 {id}，补充数据源与阈值后生成。',
    deployedEmpty: '还没有部署过规则',
    running: '运行中',
    paused: '已暂停',
    enable: '启用',
    disable: '停用',
    confirmDeleteDeployed: '删除已部署的规则「{name}」？saved search 会一并删除。',
    errDeployed: '操作失败',
    editSpl: 'SPL',
    editCron: '调度 cron',
    editSeverity: '严重度',
  },
  en: {
    title: 'Detection rules',
    handoffNote: 'Carried the query intent over — adjust it as needed.',
    errGenerate: 'Generation failed',
    okSaved: 'Saved to your rule library',
    errSave: 'Save failed',
    secIntent: 'Detection intent',
    secResult: 'Generated rule',
    advanced: 'Advanced',
    moreActions: 'More actions',
    deployHint: 'Keep enableSched=0 and watch the hit volume over a few scheduled runs before enabling it under "Deployed rules" below.',
    fieldIndex: 'Index / sourcetype',
    fieldIntent: 'Detection intent',
    intentPlaceholder: 'For example: alert when one src_ip fails to log in 5 or more times within 5 minutes',
    fieldRuleType: 'Rule type',
    ruleTypeAuto: 'Rule type: auto',
    ruleTypeScheduled: 'scheduled_search (core Splunk)',
    ruleTypeCorrelation: 'correlation (ES notable)',
    generate: 'Generate rule',
    generating: 'Generating…',
    examples: 'Examples',
    ex1: 'Source IPs with more than 5 failed logins in 5 minutes',
    ex1q: 'Alert when the same src_ip produces 5 or more sshd "Failed password" events within 5 minutes',
    ex2: 'Requests whose user_agent contains sqlmap or nikto',
    ex2q: 'Detect web requests whose http_user_agent contains scanner keywords such as sqlmap or nikto',
    ex3: 'An outbound connection within 10 seconds of a process start',
    ex3q: 'Alert when a host sees an outbound network connection within 10 seconds of an EventCode=4688 process creation, correlated by host',
    savedRules: 'Saved rules',
    errLoadSaved: 'Could not load',
    errDeleteSaved: 'Could not delete',
    confirmDelete: 'Delete the saved rule "{name}"? This cannot be undone.',
    loadFailed: 'Could not load: {err}',
    noSavedRules: 'No saved rules yet',
    untitled: '(untitled)',
    cardRuleTitle: 'Generated detection rule',
    confidence: 'Confidence: {level}',
    labelTags: 'MITRE ATT&CK',
    labelSpl: 'Detection SPL',
    labelStanza: 'savedsearches.conf stanza',
    metaCron: 'Schedule',
    metaWindow: 'Time window',
    metaTrigger: 'Trigger',
    metaNotable: 'notable',
    showFullJson: 'Show the full rule JSON',
    copyJson: 'Copy JSON',
    exportConf: 'Export .conf',
    exportConfTitle: 'Export as a savedsearches.conf stanza; review, drop it into $SPLUNK_HOME/etc/apps/<app>/local/ and reload',
    saveRule: 'Save rule',
    saveRuleTitle: 'Save to your rule library to reload or re-export later',
    verifyInSearch: 'Verify in Splunk Search',
    deployDraft: 'Deploy as draft',
    deployDraftTitle: "Write it into this app's savedsearches.conf, unscheduled; an admin enables it after review",
    deployedOk: 'Deployed "{name}" (draft, not scheduled yet)',
    deployedUpdated: 'Updated "{name}" (draft, not scheduled yet)',
    deployedNoEs: 'Enterprise Security is not installed here, so the rule was deployed as a plain alert and will not raise notables.',
    errDeploy: 'Deploy failed',
    enabledTitle: 'Enable it by hand after an ops review',
    refusalTitle: 'The model declined to answer',
    suggestLabel: 'Suggestion: ',
    suggestBody:
      'Rewrite the request with an explicit trigger condition, time window and field names (src_ip / EventCode, say) — or start from one of the examples above.',
    deployedTitle: 'Deployed rules',
    tabGenerate: 'Generate',
    tabMitre: 'ATT&CK coverage',
    mitreCoverage: 'Technique coverage',
    mitreCoverageHint: '{covered} / {total} techniques have at least one rule · {n} saved searches scanned',
    mitreWeakest: 'Weakest tactic',
    mitreOnlyOwn: 'This app only',
    mitreOnlyEnabled: 'Enabled only',
    mitreLoadFailed: 'Could not load coverage',
    mitreNoRules: 'No rule covers this',
    mitreClickToGenerate: 'Click to generate a rule for this technique',
    mitreRulesTitle: 'Rules',
    mitreEnabled: 'running',
    mitrePaused: 'unscheduled',
    mitreGapIntent: 'Detect {id} {name}',
    mitreScanned: 'ATT&CK {version}',
    mitreLegend: 'Rules: 0 / 1 / 2 / 3+',
    mitreGapNote: 'Technique {id} was brought in from the ATT&CK coverage map; add the data source and threshold, then generate.',
    deployedEmpty: 'No rules deployed yet',
    running: 'Running',
    paused: 'Paused',
    enable: 'Enable',
    disable: 'Disable',
    confirmDeleteDeployed: 'Delete the deployed rule "{name}"? The saved search is removed too.',
    errDeployed: 'Action failed',
    editSpl: 'SPL',
    editCron: 'Cron schedule',
    editSeverity: 'Severity',
  },
} satisfies Bundle<DetectionRuleKey>
