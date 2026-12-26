// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 对外通道页。样板见 `shell.ts` 开头。 */
export type NotifyKey =
  | 'title'
  | 'secOutlets'
  | 'tabTargets'
  | 'tabDeliveries'
  | 'tabSmtp'
  | 'tabAudit'
  | 'tabThreatIntel'
  | 'tabTickets'
  | 'ticketsDesc'
  | 'ticketsUnset'
  | 'ticketsProvider'
  | 'ticketsBaseUrl'
  | 'ticketsBaseUrlHint'
  | 'ticketsBaseUrlHintJira'
  | 'ticketsUsername'
  | 'ticketsUsernameSnow'
  | 'ticketsUsernameJira'
  | 'ticketsJiraLabel'
  | 'ticketsJiraPlaceholder'
  | 'ticketsToken'
  | 'ticketsTokenJira'
  | 'ticketsTokenSet'
  | 'ticketsTokenUnset'
  | 'ticketsProject'
  | 'ticketsIssueType'
  | 'ticketsTable'
  | 'ticketsTest'
  | 'ticketsTestOk'
  | 'ticketsSaved'
  | 'ticketsFooter'
  | 'deliveriesDesc'
  | 'smtpDesc'
  // 排期
  | 'periodDaily'
  | 'periodWeekly'
  | 'periodMonthly'
  | 'errLoadConfig'
  | 'errSave'
  | 'schedTitle'
  | 'schedDesc'
  | 'fieldPeriods'
  | 'fieldHour'
  | 'fieldTimezone'
  | 'hourNextDay'
  | 'fieldThreshold'
  | 'savingDots'
  | 'saved'
  | 'saveSchedule'
  // 投递目标
  | 'chFeishu'
  | 'chDingtalk'
  | 'chWecom'
  | 'chEmail'
  | 'chWebhook'
  | 'errDelete'
  | 'errTest'
  | 'targetsLabel'
  | 'addTarget'
  | 'noTargets'
  | 'targetDisabled'
  | 'secretSet'
  | 'secretStale'
  | 'smtpPasswordStale'
  | 'testSend'
  | 'confirmDelete'
  | 'groupCount'
  | 'rowActions'
  | 'badgeStale'
  | 'badgeNoSecret'
  | 'badgeRecipients'
  | 'badgeRecipientsOne'
  | 'deleteTarget'
  | 'deleteTargetBody'
  | 'noPeriods'
  | 'thresholdIs'
  | 'testOk'
  | 'testFailed'
  | 'sending'
  // 目标弹窗
  | 'errNameRequired'
  | 'errRecipientsRequired'
  | 'errWebhookRequired'
  | 'dlgCreate'
  | 'dlgEdit'
  | 'fieldChannel'
  | 'channelAria'
  | 'fieldName'
  | 'namePlaceholderEmail'
  | 'namePlaceholderChat'
  | 'fieldRecipients'
  | 'recipientsHint'
  | 'fieldSecret'
  | 'fieldWebhookUrl'
  | 'secretPlaceholderSet'
  | 'webhookPlaceholderSet'
  | 'secretPlaceholderUnset'
  | 'clearSecret'
  | 'fieldBindPeriods'
  | 'enableTarget'
  // 投递记录
  | 'dvQueued'
  | 'dvSending'
  | 'dvSent'
  | 'dvFailed'
  | 'dvDead'
  | 'errResend'
  | 'deadCount'
  | 'allStatuses'
  | 'noRecordsForStatus'
  | 'noRecords'
  | 'colKind'
  | 'colChannel'
  | 'colTarget'
  | 'colStatus'
  | 'colAttempts'
  | 'colLastError'
  | 'colUpdatedAt'
  | 'kindReport'
  | 'kindAlert'
  | 'resend'
  // SMTP
  | 'encNone'
  | 'smtpSaved'
  | 'smtpUnset'
  | 'smtpHost'
  | 'smtpEncryption'
  | 'smtpEncryptionDesc'
  | 'smtpPort'
  | 'smtpUser'
  | 'smtpUserDesc'
  | 'smtpPassword'
  | 'smtpPasswordSet'
  | 'smtpPasswordUnset'
  | 'smtpFrom'
  | 'smtpFromName'
  | 'smtpFooter'

export const notifyCopy = {
  zh: {
    title: '对外通道',
    secOutlets: '出口配置',
    tabTargets: '投递目标',
    tabDeliveries: '投递记录',
    tabSmtp: '邮件服务器',
    tabAudit: '审计转发',
    tabThreatIntel: '威胁情报',
    tabTickets: '工单系统',
    ticketsDesc: '调查结论和报告一键开成 ServiceNow 事件或 Jira issue。全局一份。',
    ticketsUnset: '还没配置工单系统：调查对话框和报告页的「开工单」按钮会提示先来这里填。',
    ticketsProvider: '系统',
    ticketsBaseUrl: '实例地址',
    ticketsBaseUrlHint: 'https 根地址，不带路径。SaaS 域默认放行；自建实例要先加进 allowed_hosts。',
    ticketsBaseUrlHintJira: 'https 根地址，不带路径。Jira Cloud 如 https://acme.atlassian.net；Jira Data Center 填自建地址，如 https://jira.example.com（要先加进 allowed_hosts）；走 api.atlassian.com 网关时填 https://api.atlassian.com/ex/jira/<cloudId>。',
    ticketsUsername: '账号',
    ticketsUsernameSnow: 'ServiceNow 用户名（Basic 认证）',
    ticketsUsernameJira: 'Jira Cloud：填账号邮箱，token 填 API token；Jira Data Center：账号留空，token 填个人访问令牌（PAT）',
    ticketsJiraLabel: 'Jira（Cloud / Data Center）',
    ticketsJiraPlaceholder: 'https://acme.atlassian.net',
    ticketsToken: '密码 / API token',
    ticketsTokenJira: '密码 / API token / PAT',
    ticketsTokenSet: '已存，留空保留',
    ticketsTokenUnset: '未存',
    ticketsProject: '项目键',
    ticketsIssueType: 'Issue 类型',
    ticketsTable: '表',
    ticketsTest: '测试连接',
    ticketsTestOk: '连接成功：{detail}',
    ticketsSaved: '工单系统已保存',
    ticketsFooter: '保存后用「测试连接」验证。',
    deliveriesDesc: '失败会自动退避重试；重试到头记为「已放弃」，修好配置后可以手动重投。',
    smtpDesc: '全局一份；所有邮件目标共用，改密码只改这里。',

    periodDaily: '日报',
    periodWeekly: '周报',
    periodMonthly: '月报',
    errLoadConfig: '加载投递配置失败',
    errSave: '保存失败',
    schedTitle: '推送排期',
    schedDesc: '定时报告生成后自动推送到下方绑定了该周期的目标。',
    fieldPeriods: '推送周期',
    fieldHour: '发送时刻',
    fieldTimezone: '时区',
    hourNextDay: '该时区 {hour}:00 早于报告生成时间（UTC 0 点 = 当地 {boundary}），报告会在次日 {hour}:00 推送。',
    fieldThreshold: '告警阈值',
    savingDots: '保存中…',
    saved: '已保存',
    saveSchedule: '保存排期',

    chFeishu: '飞书',
    chDingtalk: '钉钉',
    chWecom: '企业微信',
    chEmail: '邮件',
    chWebhook: '通用 Webhook',
    errDelete: '删除失败',
    errTest: '测试失败',
    targetsLabel: '投递目标',
    addTarget: '新增目标',
    noTargets: '还没有投递目标。点「新增目标」绑定第一个群机器人或邮件收件人。',
    targetDisabled: '已停用',
    secretSet: '已设置密钥',
    secretStale: '密钥失效，请重填（重装后旧密文解不开）',
    smtpPasswordStale: '已保存的密码这台实例解不开（重装后旧密文失效），请重填',
    testSend: '测试发送',
    confirmDelete: '确认删除？',
    groupCount: '{n} 个',
    rowActions: '{name} 的操作',
    badgeStale: '密钥失效',
    badgeNoSecret: '未设置密钥',
    badgeRecipients: '{n} 个收件人',
    badgeRecipientsOne: '{n} 个收件人',
    deleteTarget: '删除「{name}」？',
    deleteTargetBody: '这条投递目标会立即停止收到报告和告警，历史投递记录保留。此操作不可撤销。',
    noPeriods: '未绑定周期',
    thresholdIs: '阈值 {level}',
    testOk: '测试发送成功',
    testFailed: '测试失败：{err}',
    sending: '发送中…',

    errNameRequired: '请填写目标名称',
    errRecipientsRequired: '请填写收件人',
    errWebhookRequired: '请填写 webhook URL',
    dlgCreate: '新增投递目标',
    dlgEdit: '编辑投递目标',
    fieldChannel: '渠道',
    channelAria: '投递渠道',
    fieldName: '名称',
    namePlaceholderEmail: '安全运营组',
    namePlaceholderChat: 'SOC 值班群',
    fieldRecipients: '收件人',
    recipientsHint: '逗号、分号或换行分隔。',
    fieldSecret: '签名密钥（secret）',
    fieldWebhookUrl: 'Webhook 地址',
    secretPlaceholderSet: '留空不改',
    webhookPlaceholderSet: '已设置（{host}），留空不改',
    secretPlaceholderUnset: '机器人开启签名校验时才需要（可选）',
    clearSecret: '清除已设置的密钥（改为无签名）',
    fieldBindPeriods: '绑定周期',
    enableTarget: '启用该目标',

    dvQueued: '排队中',
    dvSending: '发送中',
    dvSent: '已送达',
    dvFailed: '待重试',
    dvDead: '已放弃',
    errResend: '重投失败',
    deadCount: '{n} 条已放弃',
    allStatuses: '全部状态',
    noRecordsForStatus: '这个状态下没有记录。',
    noRecords: '暂无投递记录。',
    colKind: '类型',
    colChannel: '渠道',
    colTarget: '目标',
    colStatus: '状态',
    colAttempts: '尝试',
    colLastError: '最后错误',
    colUpdatedAt: '更新于',
    kindReport: '报告',
    kindAlert: '告警',
    resend: '重投',

    encNone: '不加密',
    smtpSaved: '已保存 · 邮件目标下次投递生效',
    smtpUnset: '还没配发件服务器。邮件目标会一直投递失败，报告和告警发不出去，只有投递记录里能看到原因。',
    smtpHost: '服务器地址',
    smtpEncryption: '加密方式',
    smtpEncryptionDesc: '端口会跟着变，改过的不动',
    smtpPort: '端口',
    smtpUser: '用户名',
    smtpUserDesc: '留空表示服务器不要求认证',
    smtpPassword: '密码',
    smtpPasswordSet: '已保存；留空不改',
    smtpPasswordUnset: '应用专用密码或授权码',
    smtpFrom: '发件地址',
    smtpFromName: '发件人名称',
    smtpFooter: '保存后在「投递目标」里用邮件目标的「测试发送」验证。',
  },
  en: {
    title: 'Outbound channels',
    secOutlets: 'Outbound configuration',
    tabTargets: 'Destinations',
    tabDeliveries: 'Delivery log',
    tabSmtp: 'Mail server',
    tabAudit: 'Audit forwarding',
    tabThreatIntel: 'Threat intel',
    tabTickets: 'Ticketing',
    ticketsDesc: 'Open a ServiceNow incident or a Jira issue from an investigation or a report in one click. One connection per deployment.',
    ticketsUnset: 'No ticketing system yet: the "Open ticket" buttons on investigations and reports will point here.',
    ticketsProvider: 'System',
    ticketsBaseUrl: 'Instance URL',
    ticketsBaseUrlHint: 'https root, no path. SaaS domains are allowed by default; self-hosted instances must be added to allowed_hosts first.',
    ticketsBaseUrlHintJira: 'https root, no path. Jira Cloud: e.g. https://acme.atlassian.net. Jira Data Center: your self-hosted URL, e.g. https://jira.example.com (add it to allowed_hosts first). Through the api.atlassian.com gateway: https://api.atlassian.com/ex/jira/<cloudId>.',
    ticketsUsername: 'Account',
    ticketsUsernameSnow: 'ServiceNow user name (Basic auth)',
    ticketsUsernameJira: 'Jira Cloud: account email, with an API token as the token. Jira Data Center: leave blank and use a personal access token (PAT) as the token.',
    ticketsJiraLabel: 'Jira (Cloud / Data Center)',
    ticketsJiraPlaceholder: 'https://acme.atlassian.net',
    ticketsToken: 'Password / API token',
    ticketsTokenJira: 'Password / API token / PAT',
    ticketsTokenSet: 'Stored; leave empty to keep it',
    ticketsTokenUnset: 'Not stored',
    ticketsProject: 'Project key',
    ticketsIssueType: 'Issue type',
    ticketsTable: 'Table',
    ticketsTest: 'Test connection',
    ticketsTestOk: 'Connected: {detail}',
    ticketsSaved: 'Ticketing saved',
    ticketsFooter: 'Save, then verify with Test connection.',
    deliveriesDesc:
      'Failures retry with backoff. Once retries run out a delivery is marked "given up" — fix the configuration and resend it by hand.',
    smtpDesc: 'One server for the whole deployment. Every mail destination uses it; change the password here only.',

    periodDaily: 'Daily',
    periodWeekly: 'Weekly',
    periodMonthly: 'Monthly',
    errLoadConfig: 'Could not load the delivery configuration',
    errSave: 'Save failed',
    schedTitle: 'Schedule',
    schedDesc: 'A scheduled report is pushed to every destination below that is bound to that period.',
    fieldPeriods: 'Periods',
    fieldHour: 'Send time',
    fieldTimezone: 'Time zone',
    hourNextDay: 'In this time zone {hour}:00 comes before reports are generated (UTC midnight = {boundary} local), so reports are pushed at {hour}:00 the next day.',
    fieldThreshold: 'Alert threshold',
    savingDots: 'Saving…',
    saved: 'Saved',
    saveSchedule: 'Save the schedule',

    chFeishu: 'Feishu',
    chDingtalk: 'DingTalk',
    chWecom: 'WeCom',
    chEmail: 'Email',
    chWebhook: 'Generic webhook',
    errDelete: 'Delete failed',
    errTest: 'Test failed',
    targetsLabel: 'Destinations',
    addTarget: 'Add a destination',
    noTargets: 'No destinations yet. Add one to bind the first bot or mail recipient.',
    targetDisabled: 'disabled',
    secretSet: 'secret set',
    secretStale: 'secret unreadable — re-enter it (reinstalled; old ciphertext cannot be opened)',
    smtpPasswordStale: 'The saved password cannot be opened by this instance (reinstalled) — re-enter it',
    testSend: 'Send a test',
    confirmDelete: 'Delete?',
    groupCount: '{n}',
    rowActions: 'Actions for {name}',
    badgeStale: 'Secret invalid',
    badgeNoSecret: 'No secret',
    badgeRecipients: '{n} recipients',
    badgeRecipientsOne: '1 recipient',
    deleteTarget: 'Delete "{name}"?',
    deleteTargetBody: 'This destination stops receiving reports and alerts immediately; past deliveries are kept. This cannot be undone.',
    noPeriods: 'no period bound',
    thresholdIs: 'threshold {level}',
    testOk: 'Test delivery succeeded',
    testFailed: 'Test failed: {err}',
    sending: 'Sending…',

    errNameRequired: 'Enter a name',
    errRecipientsRequired: 'Enter the recipients',
    errWebhookRequired: 'Enter the webhook URL',
    dlgCreate: 'New destination',
    dlgEdit: 'Edit destination',
    fieldChannel: 'Channel',
    channelAria: 'Delivery channel',
    fieldName: 'Name',
    namePlaceholderEmail: 'Security operations',
    namePlaceholderChat: 'SOC on-call room',
    fieldRecipients: 'Recipients',
    recipientsHint: 'Separate with commas, semicolons or newlines.',
    fieldSecret: 'Signing secret',
    fieldWebhookUrl: 'Webhook URL',
    secretPlaceholderSet: 'Leave empty to keep it',
    webhookPlaceholderSet: 'Set ({host}) — leave empty to keep it',
    secretPlaceholderUnset: 'Only needed when the bot has signature checking on (optional)',
    clearSecret: 'Clear the stored secret (switch to unsigned)',
    fieldBindPeriods: 'Bound periods',
    enableTarget: 'Enable this destination',

    dvQueued: 'Queued',
    dvSending: 'Sending',
    dvSent: 'Delivered',
    dvFailed: 'Will retry',
    dvDead: 'Given up',
    errResend: 'Resend failed',
    deadCount: '{n} given up',
    allStatuses: 'All statuses',
    noRecordsForStatus: 'Nothing in this status.',
    noRecords: 'No deliveries yet.',
    colKind: 'Kind',
    colChannel: 'Channel',
    colTarget: 'Destination',
    colStatus: 'Status',
    colAttempts: 'Attempts',
    colLastError: 'Last error',
    colUpdatedAt: 'Updated',
    kindReport: 'report',
    kindAlert: 'alert',
    resend: 'Resend',

    encNone: 'None',
    smtpSaved: 'Saved · takes effect on the next mail delivery',
    smtpUnset:
      'No sending server configured yet. Mail destinations will keep failing — reports and alerts go nowhere, and the reason only shows up in the delivery log.',
    smtpHost: 'Server',
    smtpEncryption: 'Encryption',
    smtpEncryptionDesc: 'The port follows it, unless you changed the port yourself',
    smtpPort: 'Port',
    smtpUser: 'Username',
    smtpUserDesc: 'Leave empty if the server requires no authentication',
    smtpPassword: 'Password',
    smtpPasswordSet: 'Stored; leave empty to keep it',
    smtpPasswordUnset: 'An app password or authorisation code',
    smtpFrom: 'From address',
    smtpFromName: 'From name',
    smtpFooter: 'Save, then verify with Send a test on a mail destination under Destinations.',
  },
} satisfies Bundle<NotifyKey>
