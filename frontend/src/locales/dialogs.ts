// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { translate, type Bundle } from '@/lib/i18n'

/*
 * 两个 AI 弹窗：事件解读（解释日志 / 解读结果）和深入调查。
 *
 * 合成一份是因为它们的下半截是同一套：导出 / 分享那一组按钮、飞书发送、降级
 * 提示、重试。上半截各说各的，键前缀分开（`ex` / `inv`）。
 */
export type DialogsKey =
  // 共用
  | 'confidence'
  | 'exportShare'
  | 'copyMarkdown'
  | 'copied'
  | 'copyFailed'
  | 'clipboardUnsupported'
  | 'exportMarkdownFile'
  | 'sendToFeishu'
  | 'sentToFeishu'
  | 'sendFailedRetry'
  | 'feishuHint'
  | 'invOpenTicket'
  | 'invTicketOpened'
  | 'invTicketLinked'
  | 'invTicketHint'
  | 'invTicketFailed'
  | 'degradedTitle'
  | 'retry'
  // 事件解读
  | 'exErrExplain'
  | 'exHeadingResult'
  | 'exHeadingLog'
  | 'exTitleResult'
  | 'exTitleLog'
  | 'exWhatResult'
  | 'exWhatLog'
  | 'exReanalyseTitle'
  | 'exReanalyse'
  | 'exOpenInInvestigation'
  | 'exMdSeverity'
  | 'exMdConfidence'
  | 'exMdKeyFields'
  | 'exMdIndicators'
  | 'exMdInvestigation'
  | 'exRagUsed'
  | 'exRagUsedOne'
  | 'exSecKeyFields'
  | 'exSecIndicators'
  | 'exSecInvestigation'
  | 'exSecInvestigationClickable'
  | 'exUseSuggestionTitle'
  | 'exDegradedBody'
  | 'exAnalysing'
  // 深入调查
  | 'invTitle'
  | 'invErrInvestigate'
  | 'invStageSubmit'
  | 'invStageAnalyze'
  | 'invSubjectHint'
  | 'invDetectionQuestion'
  | 'invNotifyPushed'
  | 'invNotifyPushedOne'
  | 'invNotifyNoChannel'
  | 'invNotifyFailed'
  | 'invConfirmEscalate'
  | 'invReportTitle'
  | 'invFeishuDoc'
  | 'invFeishuAnnounced'
  | 'invFeishuAnnouncedOne'
  | 'invFeishuSubmitted'
  | 'invFeishuFailed'
  | 'invErrExport'
  | 'invLikelyFp'
  | 'invAgenticRounds'
  | 'invRounds'
  | 'invRoundsOne'
  | 'invContextCount'
  | 'invContextCountOne'
  | 'invRagCount'
  | 'invRagCountOne'
  | 'invPastCount'
  | 'invPastCountOne'
  | 'invFollowupLabel'
  | 'invFollowupPlaceholder'
  | 'invFollowupHintAgentic'
  | 'invFollowupHintSingle'
  | 'invFollowupSend'
  | 'invFollowupAsking'
  | 'invFollowupAsked'
  | 'invFollowupBack'
  | 'invErrFollowup'
  | 'invGeneratingReport'
  | 'invDownloaded'
  | 'invExportReport'
  | 'invDisposition'
  | 'invToDetectionRuleTitle'
  | 'invToDetectionRule'
  | 'invNotifyTitle'
  | 'invNotified'
  | 'invNotify'
  | 'invEsTitle'
  | 'invEsHint'
  | 'invEsStatus'
  | 'invEsWrite'
  | 'invEsWritten'
  | 'invEsConfirmReopen'
  | 'invEsConfirmReopenOne'
  | 'invEsInvalid'
  | 'invEsInvalidOne'
  | 'invEsReopenDeclined'
  | 'invEsReopenDeclinedOne'
  | 'invEsCommentPrefix'
  | 'invEsCustomHint'
  | 'esStatusNew'
  | 'esStatusInProgress'
  | 'esStatusPending'
  | 'esStatusResolved'
  | 'esStatusClosed'
  | 'esDispUnassigned'
  | 'esDispTruePositive'
  | 'esDispBenignPositive'
  | 'esDispFpLogic'
  | 'esDispFpData'
  | 'esDispOther'
  | 'esDispUndetermined'
  | 'invSecFp'
  | 'invSecTimeline'
  | 'invSecKillChain'
  | 'invColTechnique'
  | 'invColEvidence'
  | 'invSecAssets'
  | 'invSecRecommendation'
  | 'invSecAgentic'
  | 'invStepFailed'
  | 'invStepRefused'
  | 'invUnverified'
  | 'invUnverifiedCount'
  | 'invUnverifiedTitle'
  | 'invStepHits'
  | 'invStepHitsOne'
  | 'invTraceOk'
  | 'invTraceOkOne'
  | 'invTraceFailed'
  | 'invTraceFailedOne'
  | 'invTraceRefused'
  | 'invTraceRefusedOne'
  | 'invTraceFailedRefused'
  | 'invTraceTruncated'
  | 'invStepArgs'
  | 'invDegradedBody'
  | 'invFallbackBody'
  | 'invFallbackAlertOnly'
  | 'invAnalysing'

export const dialogsCopy = {
  zh: {
    confidence: '置信度',
    exportShare: '导出 / 分享',
    copyMarkdown: '复制 Markdown',
    copied: '已复制',
    copyFailed: '复制失败',
    clipboardUnsupported: '当前环境不支持剪贴板，请改用「导出」',
    exportMarkdownFile: '导出 Markdown 文件',
    sendToFeishu: '发送到飞书',
    sentToFeishu: '已发送到飞书',
    sendFailedRetry: '发送失败，重试',
    feishuHint: '生成飞书云文档并通告到群。发过即锁，避免刷屏。',
    invOpenTicket: '开工单',
    invTicketOpened: '已开单 {key}',
    invTicketLinked: '工单 {key}',
    invTicketHint: '按事件报告正文开一张 ServiceNow / Jira 工单（对外通道 → 工单系统里配置）。同一结论只开一次。',
    invTicketFailed: '开工单失败',
    degradedTitle: 'AI 结果降级',
    retry: '重试',

    exErrExplain: '解释失败',
    exHeadingResult: '解读结果',
    exHeadingLog: '解释日志',
    exTitleResult: '查询结果解读',
    exTitleLog: '日志解释',
    exWhatResult: '这批查询结果',
    exWhatLog: '这条日志',
    exReanalyseTitle: '忽略缓存，重新让 AI 分析一次',
    exReanalyse: '重新分析',
    exOpenInInvestigation: '在告警调查中打开',
    exMdSeverity: '- 严重度：{v}',
    exMdConfidence: '- 置信度：{v}',
    exMdKeyFields: '## 关键字段',
    exMdIndicators: '## 关注点',
    exMdInvestigation: '## 排查建议',
    exRagUsed: '参考了 {n} 篇知识库文档',
    exRagUsedOne: '参考了 {n} 篇知识库文档',
    exSecKeyFields: '关键字段',
    exSecIndicators: '关注点',
    exSecInvestigation: '排查建议',
    exSecInvestigationClickable: '排查建议 · 点击任意一条按它重新查询',
    exUseSuggestionTitle: '按这条建议重新生成查询',
    exDegradedBody: '模型本次返回无法解析，下方为安全占位结果。请稍后重试，或换一条日志再试。',
    exAnalysing: 'AI 正在分析{what}…',

    invTitle: '告警调查',
    invErrInvestigate: '调查失败',
    invStageSubmit: '已提交告警',
    invStageAnalyze: '取证与分析中（agentic 引擎会自行查日志，可能需要 30–60 秒）',
    invSubjectHint: '（重点主体 {type}:{id}）',
    invDetectionQuestion: '检测并告警：{alertType}{subjectHint}。{summary}',
    invNotifyPushed: '已推送 {n} 个渠道',
    invNotifyPushedOne: '已推送 {n} 个渠道',
    invNotifyNoChannel: '无匹配渠道：未配置飞书目标，或严重度未达其阈值（在「对外通道」里配置）',
    invNotifyFailed: '推送失败',
    invConfirmEscalate: '已标记为升级。是否推送给值班 / 飞书群？',
    invReportTitle: '安全调查报告 · {alertType}',
    invFeishuDoc: '云文档：{url}',
    invFeishuAnnounced: '已通告 {n} 个飞书群',
    invFeishuAnnouncedOne: '已通告 {n} 个飞书群',
    invFeishuSubmitted: '已提交',
    invFeishuFailed: '发送失败',
    invErrExport: '导出失败',
    invLikelyFp: '疑似误报',
    invAgenticRounds: '自主调查',
    invRounds: '{n} 轮',
    invRoundsOne: '{n} 轮',
    invContextCount: '上下文 {n} 条',
    invContextCountOne: '上下文 {n} 条',
    invRagCount: '知识库 {n} 篇',
    invRagCountOne: '知识库 {n} 篇',
    invPastCount: '历史调查 {n} 次',
    invPastCountOne: '历史调查 {n} 次',
    invFollowupLabel: '追问',
    invFollowupPlaceholder: '例如：这个 IP 之后有没有登录成功？',
    invFollowupHintAgentic: 'AI 会按你的问题继续查日志，再更新结论。',
    invFollowupHintSingle: '根据这份结论和告警前后的日志回答，不会再查其他时间段。',
    invFollowupSend: '发送',
    invFollowupAsking: '回答中…',
    invFollowupAsked: '追问：{q}',
    invFollowupBack: '返回上一份结论',
    invErrFollowup: '追问失败，请重试',
    invGeneratingReport: '正在生成报告…',
    invDownloaded: '已下载 {size}',
    invExportReport: '导出事件报告 (Markdown)',
    invDisposition: '处置',
    invToDetectionRuleTitle: '把确认的威胁转成检测规则（调度搜索），挡下次',
    invToDetectionRule: '转成检测规则',
    invNotifyTitle: '把这条调查结论推送到已配置的飞书渠道',
    invNotified: '已推送',
    invNotify: '推送结论',
    invEsTitle: '写回 ES notable',
    invEsHint: '写回 Incident Review 里的这条 notable。',
    invEsStatus: '状态',
    invEsWrite: '写回 ES',
    invEsWritten: '已写回 {count} 条',
    invEsConfirmReopen: '{n} 条 notable 在 ES 里已经结束（已解决 / 已关闭），或者没能读到它们的状态，选的状态会把它们重新打开。继续吗？',
    invEsConfirmReopenOne: '{n} 条 notable 在 ES 里已经结束（已解决 / 已关闭），或者没能读到它们的状态，选的状态会把它们重新打开。继续吗？',
    invEsInvalid: '{n} 条不是 ES notable ID，没有发给 ES',
    invEsInvalidOne: '{n} 条不是 ES notable ID，没有发给 ES',
    invEsReopenDeclined: '{n} 条在 ES 里已结束，没有重新打开',
    invEsReopenDeclinedOne: '{n} 条在 ES 里已结束，没有重新打开',
    invEsCommentPrefix: 'Copilot 调查结论',
    invEsCustomHint: '自定义状态在 ES 8 Mission Control 里仍显示为「新建」（ES 自身的限制），Incident Review 显示正确。',
    esStatusNew: '新建',
    esStatusInProgress: '处理中',
    esStatusPending: '待定',
    esStatusResolved: '已解决',
    esStatusClosed: '已关闭',
    esDispUnassigned: '未分配',
    esDispTruePositive: '真阳性 - 可疑活动',
    esDispBenignPositive: '良性阳性 - 可疑但符合预期',
    esDispFpLogic: '误报 - 分析逻辑有误',
    esDispFpData: '误报 - 数据不准确',
    esDispOther: '其他',
    esDispUndetermined: '无法确定',
    invSecFp: '误报判定',
    invSecTimeline: '时间线',
    invSecKillChain: '攻击链',
    invColTechnique: '技术名',
    invColEvidence: '证据',
    invSecAssets: '受影响资产',
    invSecRecommendation: '处置建议',
    invSecAgentic: '检索过程 (agentic)',
    invStepFailed: '失败',
    invStepRefused: '已拒绝',
    invUnverified: '未核实',
    invUnverifiedCount: '{n} 项未核实',
    invUnverifiedTitle: '检索到的证据里找不到：{v}',
    invStepHits: '命中 {n} 条',
    invStepHitsOne: '命中 {n} 条',
    invTraceOk: '{n} 步，全部成功',
    invTraceOkOne: '{n} 步，全部成功',
    invTraceFailed: '{n} 步，{f} 步失败',
    invTraceFailedOne: '{n} 步，{f} 步失败',
    invTraceRefused: '{n} 步，{r} 步被拒绝',
    invTraceRefusedOne: '{n} 步，{r} 步被拒绝',
    invTraceFailedRefused: '{n} 步，{f} 步失败，{r} 步被拒绝',
    invTraceTruncated: '（共 {n} 步，仅显示前 {shown} 步）',
    invStepArgs: '调用参数',
    invDegradedBody: '模型本次返回无法解析，下方为安全占位结果。请稍后重试，或换一条告警再试。',
    invFallbackBody: '自主调查未完成，以下结论由简化分析生成（复用了 {n} 次检索结果）。',
    invFallbackAlertOnly: '自主调查未完成，以下结论由简化分析生成（仅分析了告警本身）。',
    invAnalysing: 'AI 正在分析告警 + 拉取上下文（可能要 30-60 秒）…',
  },
  en: {
    confidence: 'Confidence',
    exportShare: 'Export / share',
    copyMarkdown: 'Copy Markdown',
    copied: 'Copied',
    copyFailed: 'Could not copy',
    clipboardUnsupported: 'The clipboard is unavailable here — use Export instead',
    exportMarkdownFile: 'Export a Markdown file',
    sendToFeishu: 'Send to Feishu',
    sentToFeishu: 'Sent to Feishu',
    sendFailedRetry: 'Send failed — retry',
    feishuHint: 'Creates a Feishu doc and announces it to the group. Locked after one send so it cannot spam.',
    invOpenTicket: 'Open ticket',
    invTicketOpened: 'Ticket {key} opened',
    invTicketLinked: 'Ticket {key}',
    invTicketHint: 'Open a ServiceNow / Jira ticket with the incident report as its body (configured under Outbound channels → Ticketing). One ticket per verdict.',
    invTicketFailed: 'Opening the ticket failed',
    degradedTitle: 'Degraded AI result',
    retry: 'Retry',

    exErrExplain: 'Could not explain',
    exHeadingResult: 'Result readout',
    exHeadingLog: 'Log explanation',
    exTitleResult: 'Query result readout',
    exTitleLog: 'Log explanation',
    exWhatResult: 'these results',
    exWhatLog: 'this log line',
    exReanalyseTitle: 'Ignore the cache and have the AI analyse it again',
    exReanalyse: 'Analyse again',
    exOpenInInvestigation: 'Open as an investigation',
    exMdSeverity: '- Severity: {v}',
    exMdConfidence: '- Confidence: {v}',
    exMdKeyFields: '## Key fields',
    exMdIndicators: '## What to watch',
    exMdInvestigation: '## Next steps',
    exRagUsed: 'Used {n} runbook documents',
    exRagUsedOne: 'Used 1 runbook document',
    exSecKeyFields: 'Key fields',
    exSecIndicators: 'What to watch',
    exSecInvestigation: 'Next steps',
    exSecInvestigationClickable: 'Next steps · click one to re-query with it',
    exUseSuggestionTitle: 'Regenerate the query from this suggestion',
    exDegradedBody:
      'The model returned something unparseable, so a safe placeholder is shown below. Try again shortly, or with a different log line.',
    exAnalysing: 'Analysing {what}…',

    invTitle: 'Alert investigation',
    invErrInvestigate: 'Investigation failed',
    invStageSubmit: 'Alert submitted',
    invStageAnalyze: 'Gathering evidence and analysing (the agentic engine runs its own searches; 30–60 s)',
    invSubjectHint: ' (focus subject {type}:{id})',
    invDetectionQuestion: 'Detect and alert: {alertType}{subjectHint}. {summary}',
    invNotifyPushed: 'Pushed to {n} channels',
    invNotifyPushedOne: 'Pushed to 1 channel',
    invNotifyNoChannel:
      'No matching channel: no Feishu destination is configured, or the severity is below its threshold (set it up under Notifications)',
    invNotifyFailed: 'Push failed',
    invConfirmEscalate: 'Marked as escalated. Push it to the on-call channel?',
    invReportTitle: 'Security investigation report · {alertType}',
    invFeishuDoc: 'Doc: {url}',
    invFeishuAnnounced: 'Announced to {n} Feishu groups',
    invFeishuAnnouncedOne: 'Announced to 1 Feishu group',
    invFeishuSubmitted: 'Submitted',
    invFeishuFailed: 'Send failed',
    invErrExport: 'Export failed',
    invLikelyFp: 'Likely false positive',
    invAgenticRounds: 'Agentic',
    invRounds: '{n} rounds',
    invRoundsOne: '1 round',
    invContextCount: '{n} context docs',
    invContextCountOne: '1 context doc',
    invRagCount: '{n} runbook passages',
    invRagCountOne: '1 runbook passage',
    invPastCount: '{n} past investigations',
    invPastCountOne: '1 past investigation',
    invFollowupLabel: 'Follow-up question',
    invFollowupPlaceholder: 'For example: did this IP log in successfully afterwards?',
    invFollowupHintAgentic: 'The AI searches the logs for your question, then updates the conclusion.',
    invFollowupHintSingle: 'Answered from this conclusion and the logs around the alert. No other time range is searched.',
    invFollowupSend: 'Ask',
    invFollowupAsking: 'Answering…',
    invFollowupAsked: 'Follow-up: {q}',
    invFollowupBack: 'Back to the previous conclusion',
    invErrFollowup: 'The follow-up failed. Try again.',
    invGeneratingReport: 'Generating the report…',
    invDownloaded: 'Downloaded {size}',
    invExportReport: 'Export the incident report (Markdown)',
    invDisposition: 'Disposition',
    invToDetectionRuleTitle: 'Turn a confirmed threat into a detection rule (scheduled search) so it is caught next time',
    invToDetectionRule: 'Make a detection rule',
    invNotifyTitle: 'Push this conclusion to the configured Feishu channels',
    invNotified: 'Pushed',
    invNotify: 'Push the conclusion',
    invEsTitle: 'Write back to the ES notable',
    invEsHint: 'Writes to this notable in Incident Review.',
    invEsStatus: 'Status',
    invEsWrite: 'Write back to ES',
    invEsWritten: 'Wrote back {count}',
    invEsConfirmReopen: '{n} notables are resolved or closed in ES, or their state could not be read, and the chosen status would reopen them. Continue?',
    invEsConfirmReopenOne: '1 notable is resolved or closed in ES, or its state could not be read, and the chosen status would reopen it. Continue?',
    invEsInvalid: '{n} were not ES notable IDs and were not sent to ES',
    invEsInvalidOne: '1 was not an ES notable ID and was not sent to ES',
    invEsReopenDeclined: '{n} are resolved or closed in ES and were left as they are',
    invEsReopenDeclinedOne: '1 is resolved or closed in ES and was left as it is',
    invEsCommentPrefix: 'Copilot investigation',
    invEsCustomHint: 'ES 8 Mission Control still shows custom statuses as New (an ES limitation); Incident Review shows them correctly.',
    esStatusNew: 'New',
    esStatusInProgress: 'In progress',
    esStatusPending: 'Pending',
    esStatusResolved: 'Resolved',
    esStatusClosed: 'Closed',
    esDispUnassigned: 'Unassigned',
    esDispTruePositive: 'True Positive - Suspicious Activity',
    esDispBenignPositive: 'Benign Positive - Suspicious But Expected',
    esDispFpLogic: 'False Positive - Incorrect Analytic Logic',
    esDispFpData: 'False Positive - Inaccurate Data',
    esDispOther: 'Other',
    esDispUndetermined: 'Undetermined',
    invSecFp: 'False-positive assessment',
    invSecTimeline: 'Timeline',
    invSecKillChain: 'Kill chain',
    invColTechnique: 'Technique',
    invColEvidence: 'Evidence',
    invSecAssets: 'Affected assets',
    invSecRecommendation: 'Recommended action',
    invSecAgentic: 'Retrieval trace (agentic)',
    invStepFailed: 'failed',
    invStepRefused: 'refused',
    invUnverified: 'Unverified',
    invUnverifiedCount: '{n} unverified',
    invUnverifiedTitle: 'Not found in the retrieved evidence: {v}',
    invStepHits: '{n} hits',
    invStepHitsOne: '1 hit',
    invTraceOk: '{n} steps, all succeeded',
    invTraceOkOne: '1 step, succeeded',
    invTraceFailed: '{n} steps, {f} failed',
    invTraceFailedOne: '1 step, failed',
    invTraceRefused: '{n} steps, {r} refused',
    invTraceRefusedOne: '1 step, refused',
    invTraceFailedRefused: '{n} steps, {f} failed, {r} refused',
    invTraceTruncated: ' (showing the first {shown} of {n})',
    invStepArgs: 'Call arguments',
    invDegradedBody:
      'The model returned something unparseable, so a safe placeholder is shown below. Try again shortly, or with a different alert.',
    invFallbackBody:
      'Agentic investigation did not finish; this result comes from a simplified analysis (reusing {n} search(es)).',
    invFallbackAlertOnly:
      'Agentic investigation did not finish; this result comes from a simplified analysis of the alert alone.',
    invAnalysing: 'Analysing the alert and pulling context (this can take 30–60 seconds)…',
  },
} satisfies Bundle<DialogsKey>

/* ES status ids → our labels for the five ES defaults. A customer-made status,
 * or a default one renamed in ES (e.g. 2 → "Triage"), keeps the label ES gave it. */
export const ES_STATUS_KEY: Record<string, DialogsKey> = {
  '1': 'esStatusNew', '2': 'esStatusInProgress', '3': 'esStatusPending',
  '4': 'esStatusResolved', '5': 'esStatusClosed',
}
/** ES's own default labels (reviewstatuses.conf), which differ in case from ours. */
const ES_STATUS_DEFAULT: Record<string, string> = {
  '1': 'New', '2': 'In Progress', '3': 'Pending', '4': 'Resolved', '5': 'Closed',
}

/** Our copy for k while ES's label is empty or still esDefault; else ES's label. */
function oursIfDefault(k: DialogsKey | undefined, esDefault: string | undefined, id: string, label: string): string {
  const stock = !label || label.trim().toLowerCase() === (esDefault ?? '').toLowerCase()
  return k && stock ? translate(dialogsCopy, k) : label || id
}

export function esStatusLabel(id: string | null | undefined, label: string | null | undefined): string {
  return oursIfDefault(ES_STATUS_KEY[id ?? ''], ES_STATUS_DEFAULT[id ?? ''], id ?? '', label ?? '')
}

/* ES 8's seven default dispositions (disposition:0–6). Unlike a status, a
 * disposition's label is often renamed per customer: ours is used only while ES
 * still has the default English label (or none). */
export const ES_DISPOSITION_KEY: Record<string, DialogsKey> = {
  'disposition:0': 'esDispUnassigned',
  'disposition:1': 'esDispTruePositive',
  'disposition:2': 'esDispBenignPositive',
  'disposition:3': 'esDispFpLogic',
  'disposition:4': 'esDispFpData',
  'disposition:5': 'esDispOther',
  'disposition:6': 'esDispUndetermined',
}

export function esDispositionLabel(id: string | null | undefined, label: string | null | undefined): string {
  const k = ES_DISPOSITION_KEY[id ?? '']
  return oursIfDefault(k, k && dialogsCopy.en[k], id ?? '', label ?? '')
}
