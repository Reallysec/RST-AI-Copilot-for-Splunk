// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 系统设置页。样板见 `shell.ts` 开头。
 *
 * 相比 Elastic 版少了「Elasticsearch 连接」一族键：Splunk 连接是 App 内隐式的。
 * 在线更新从 GitHub 公开 Release 取签名清单，应用内安装 + 重启。 */
export type SettingsKey =
  | 'mcpPortInvalid'
  | 'title'
  | 'secDataAccess'
  | 'secVersion'
  | 'cardDataTitle'
  | 'fieldWhitelist'
  | 'fieldWhitelistDesc'
  | 'fieldMasking'
  | 'maskCloud'
  | 'maskPrivate'
  | 'maskAirgapped'
  | 'maskingBlocked'
  // 报告卡
  | 'secReports'
  | 'reportsCardTitle'
  | 'reportLang'
  | 'reportLangDesc'
  // 审计卡
  | 'auditCardTitle'
  | 'auditAlwaysOn'
  | 'syslogDesc'
  | 'webhookDesc'
  | 'keepCurrent'
  | 'tiCardTitle'
  | 'tiCardDesc'
  | 'tiEnabled'
  | 'tiEndpoint'
  | 'tiEndpointDesc'
  | 'tiAllowedHosts'
  | 'tiAllowedHostsDesc'
  | 'tiAuthHeader'
  | 'tiAuthHeaderDesc'
  | 'tiApiKey'
  | 'tiApiKeyDesc'
  | 'tiCloudEgress'
  | 'tiCloudEgressDesc'
  | 'tlsVerify'
  | 'auditSyslogUrl'
  | 'auditWebhookUrl'
  | 'auditWebhookHeaders'
  | 'tlsVerifyDesc'
  | 'tlsDefault'
  | 'tlsOn'
  | 'tlsOff'
  // 版本卡
  | 'versionCardTitle'
  | 'versionCurrent'
  | 'versionBuild'
  | 'versionHow'
  | 'updateField'
  | 'updateLatest'
  | 'updateFound'
  | 'updateCheckFailed'
  | 'updateAction'
  | 'updateDownloading'
  | 'updateBackingUp'
  | 'updateInstalling'
  | 'updateInstalled'
  | 'updateRestart'
  | 'updateRestartTitle'
  | 'updateRestartBody'
  | 'updateRestarting'
  | 'updateBackupNote'
  | 'updateBlockedCloud'
  | 'updateBlockedShc'
  | 'updateBlockedSplunkbase'
  | 'updateRetry'
  | 'updatePendingRestart'
  | 'notesTitle'
  | 'notesPrecautions'
  | 'notesMissing'
  | 'updateConfirmTitle'
  | 'updateConfirmBody'
  | 'historyTitle'
  | 'historyAll'
  | 'historyFromTo'
  | 'historySuccess'
  | 'historyFailed'
  | 'historyRolledBack'
  | 'historyMeta'
  | 'historyOnline'
  | 'historyPackage'
  | 'historyStill'
  | 'noticeTitle'
  | 'noticeDesc'
  | 'noticeOk'
  // 保存浮条
  | 'unsavedChanges'
  | 'discard'
  | 'saveAndApply'
  // MCP 接入
  | 'secMcp'
  | 'mcpCardTitle'
  | 'mcpCardDesc'
  | 'mcpEnabled'
  | 'mcpEnabledDesc'
  | 'mcpPort'
  | 'mcpApplyPort'
  | 'mcpSearchAccount'
  | 'mcpSearchAccountDesc'
  | 'mcpSearchAccountName'
  | 'mcpSearchToken'
  | 'mcpSearchSave'
  | 'mcpSearchOn'
  | 'mcpSearchOff'
  | 'mcpSearchWarn'
  | 'mcpBindWarn'
  | 'mcpStatus'
  | 'mcpAlive'
  | 'mcpDown'
  | 'mcpOff'
  | 'mcpTokens'
  | 'mcpTokensDesc'
  | 'mcpTokenName'
  | 'mcpTokenRole'
  | 'mcpIssue'
  | 'mcpRevoke'
  | 'mcpRevoked'
  | 'mcpRevokeTitle'
  | 'mcpRevokeBody'
  | 'mcpNoTokens'
  | 'mcpNewToken'
  | 'mcpNewTokenDesc'
  | 'mcpCalls'
  | 'mcpLastUsed'
  | 'mcpNever'
  | 'mcpExamples'
  | 'mcpExamplesDesc'
  | 'mcpAdvanced'
  | 'mcpSaved'
  | 'roleViewer'
  | 'roleAnalyst'
  | 'roleAdmin'

export const settingsCopy = {
  zh: {
    mcpPortInvalid: '端口须是 1–65535 之间的整数',
    title: '系统设置',
    secDataAccess: '数据访问范围与脱敏',
    secVersion: '版本',
    cardDataTitle: '数据访问',
    fieldWhitelist: '索引白名单',
    fieldWhitelistDesc: '逗号分隔。AI 自主探查（列索引 / 取字段 / 试跑 SPL）只允许这些索引；留空不限制',
    fieldMasking: '字段脱敏模式',
    /* 档位名括号里留英文 —— 这三个值要和后端设置里的值对得上，排障时截图给到的
       也是同一个词。英文那边不需要括号，档位名本来就是那个词。 */
    maskCloud: '云端（cloud）',
    maskPrivate: '私有（private）',
    maskAirgapped: '离网（airgapped）',
    maskingBlocked: '当前 license 不允许「{mode}」，可用：{available}',

    secReports: '报告',
    reportsCardTitle: '报告',
    reportLang: '定时报告语言',
    reportLangDesc: '按日 / 周 / 月自动生成的报告归档用这个语言。报告页上手动生成的报告跟随各自的界面语言。',

    auditCardTitle: '审计 + 多通道转发',
    auditAlwaysOn: '审计本身永远开着，落在 index=_internal sourcetype=copilot:audit；这里只配额外的转发出口',
    syslogDesc: '可选；RFC 5424，tcp:// 或 tls://（不支持 UDP）',
    webhookDesc: '可选；POST JSON',
    keepCurrent: '留空保留现值',
    tiCardTitle: '威胁情报查询',
    tiCardDesc: 'AI 研判时可以把 IP、域名或文件哈希发到外部情报服务（如 AbuseIPDB、VirusTotal）查询。默认关闭；未配置时这个工具不可用，不影响其他功能。',
    tiEnabled: '启用',
    tiEndpoint: '接口地址',
    tiEndpointDesc: '必须是 https，并用 {indicator} 表示要查询的指标，可选 {kind}（ip / domain / hash）。',
    tiAllowedHosts: '允许的主机',
    tiAllowedHostsDesc: '接口地址的主机必须在这个列表里，逗号分隔。留空 = api.abuseipdb.com、www.virustotal.com、virustotal.com。',
    tiAuthHeader: '认证头',
    tiAuthHeaderDesc: '放 API Key 的 HTTP 头名称，如 Key（AbuseIPDB）或 x-apikey（VirusTotal）。',
    tiApiKey: 'API Key',
    tiApiKeyDesc: '存在 Splunk 凭据存储里。更换接口地址、主机或认证头时需要重新填写。',
    tiCloudEgress: '云端脱敏模式下也允许',
    tiCloudEgressDesc: '默认只在私有 / 离线脱敏模式下外发。打开后，云端模式也会把指标发给情报服务。',
    tlsVerify: 'TLS 校验',
    auditSyslogUrl: 'Syslog 地址',
    auditWebhookUrl: 'Webhook 地址',
    auditWebhookHeaders: 'Webhook 请求头',
    tlsVerifyDesc: '只影响 webhook 与 tls:// syslog',
    tlsDefault: '默认（校验）',
    tlsOn: '校验',
    tlsOff: '不校验',

    versionCardTitle: '版本',
    versionCurrent: '当前版本',
    versionBuild: '构建号',
    versionHow: '新版本从 GitHub 公开 Release 下载，签名校验通过才会安装；配置与知识库都在 local/ 与 KV store 里，升级不丢。',
    updateField: '在线更新',
    updateLatest: '已是最新',
    updateFound: '发现新版本 {version}',
    updateCheckFailed: '检查更新失败',
    updateAction: '更新到 {version}',
    updateDownloading: '正在下载 {pct}%',
    updateBackingUp: '正在备份当前版本…',
    updateInstalling: '正在安装…',
    updateInstalled: '{version} 已安装，重启 Splunk 后生效。',
    updateRestart: '立即重启 Splunk',
    updateRestartTitle: '现在重启 Splunk？',
    updateRestartBody: '重启通常需要 1–3 分钟，期间所有用户都无法使用 Splunk，正在运行的搜索会中断。',
    updateRestarting: 'Splunk 正在重启，完成后本页会自动刷新…',
    updateBackupNote: '安装前已备份原版本：{path}。需要回退时，在「管理 App」里上传这个文件即可。',
    updateBlockedCloud: '暂不支持 Splunk Cloud：应用内在线更新无法通过 Cloud 审核。',
    updateBlockedShc: '这台是搜索头集群成员，App 由 deployer 分发，请在 deployer 上更新。',
    updateBlockedSplunkbase: '此安装包由 Splunkbase 分发，应用内更新已关闭。有新版本时 Splunk 会在「管理应用」里提示，请在那里更新。',
    updateRetry: '重试',
    updatePendingRestart: '待重启',
    notesTitle: '更新内容',
    notesPrecautions: '升级前请注意',
    notesMissing: '没有取到更新说明',
    updateConfirmTitle: '从 {from} 更新到 {to}',
    updateConfirmBody: '会先下载并备份当前版本，再安装；安装后需要重启 Splunk 才生效。',
    historyTitle: '更新记录',
    historyAll: '查看全部版本',
    historyFromTo: '{from} → {to}',
    historySuccess: '成功',
    historyFailed: '失败',
    historyRolledBack: '已回滚',
    historyMeta: '操作人：{user} · 方式：{method}',
    historyOnline: '在线',
    historyPackage: '离线包或命令行',
    historyStill: '当前仍是 {version}。',
    noticeTitle: '已从 {from} 更新到 {to}',
    noticeDesc: '以后可以在「系统设置 → 更新记录」里再看。',
    noticeOk: '知道了',

    unsavedChanges: '有未保存的更改',
    discard: '撤销',
    saveAndApply: '保存并应用',

    secMcp: 'MCP 接入',
    mcpCardTitle: 'MCP 接入',
    mcpCardDesc: '把只读工具（列索引 / 取字段 / 试跑 SPL / 知识库 / 资产 / 威胁情报）和调查、分诊、解读、NL→SPL 暴露给外部 agent（Claude Desktop、Cursor、自研 agent）。协议 MCP Streamable HTTP，Bearer 令牌鉴权。',
    mcpEnabled: '启用 MCP server',
    mcpEnabledDesc: '开关即刻生效：启用会拉起常驻进程，停用会结束它。默认只监听 127.0.0.1，跨机接入请前置 TLS 反代。',
    mcpPort: '端口',
    mcpApplyPort: '应用端口',
    mcpSearchAccount: '搜索账号',
    mcpSearchAccountDesc: '索引类工具（run_spl、list_indexes、list_sourcetypes、get_fields）以这个低权限 Splunk 账号的身份执行，由 splunkd 强制它的索引权限。给它只配 copilot_use 和需要开放的索引读权限。未配置前，这几个工具停用；知识库 / 资产 / 大模型工具不受影响。令牌是为该账号创建的 Splunk 认证令牌，只写不回显。',
    mcpSearchAccountName: '账号名',
    mcpSearchToken: '认证令牌',
    mcpSearchSave: '保存账号',
    mcpSearchOn: '已配置',
    mcpSearchOff: '未配置',
    mcpSearchWarn: '未配置搜索账号：run_spl 等索引工具已停用。',
    mcpBindWarn: '当前监听 {bind}：MCP 是明文 HTTP，令牌和结果会以明文经过网络。请在前面加 TLS 反向代理，或改回 127.0.0.1。',
    mcpStatus: '进程状态',
    mcpAlive: '运行中',
    mcpDown: '未响应',
    mcpOff: '已停用',
    mcpTokens: '访问令牌',
    mcpTokensDesc: '每把令牌绑定一个角色档：viewer 只能读和生成 SPL，analyst 可调查 / 分诊，admin 全部。令牌只在签发时显示一次；吊销立即生效。',
    mcpTokenName: '名称',
    mcpTokenRole: '角色',
    mcpIssue: '签发',
    mcpRevoke: '吊销',
    mcpRevoked: '已吊销',
    mcpRevokeTitle: '吊销令牌「{name}」？',
    mcpRevokeBody: '使用这个令牌的客户端会立即无法连接，且无法恢复。',
    mcpNoTokens: '还没有令牌。',
    mcpNewToken: '新令牌（只显示这一次，请立即复制）',
    mcpNewTokenDesc: '关掉这条后无法再取回；丢了就吊销重签。',
    mcpCalls: '调用',
    mcpLastUsed: '最近使用',
    mcpNever: '从未',
    mcpExamples: '接入示例',
    mcpAdvanced: '高级',
    mcpExamplesDesc: '把 <TOKEN> 换成上面签发的令牌。Splunk 在本机以外时，把 127.0.0.1 换成反代地址（反代必须启用 TLS：MCP 本身是明文 HTTP）。',
    mcpSaved: '已保存',
    roleViewer: 'viewer（只读）',
    roleAnalyst: 'analyst（可调查 / 分诊）',
    roleAdmin: 'admin（全部）',
  },
  en: {
    mcpPortInvalid: 'The port must be a whole number from 1 to 65535',
    title: 'Settings',
    secDataAccess: 'Data scope and masking',
    secVersion: 'Version',
    cardDataTitle: 'Data access',
    fieldWhitelist: 'Index allowlist',
    fieldWhitelistDesc: 'Comma-separated. Autonomous probing by the AI (list indexes / fields / dry-run SPL) is confined to these; empty = unrestricted',
    fieldMasking: 'Field masking',
    maskCloud: 'Cloud',
    maskPrivate: 'Private',
    maskAirgapped: 'Air-gapped',
    maskingBlocked: 'This license does not allow "{mode}". Available: {available}',

    secReports: 'Reports',
    reportsCardTitle: 'Reports',
    reportLang: 'Scheduled report language',
    reportLangDesc: "Language of the daily / weekly / monthly reports generated on schedule. Reports generated from the Reports page follow each user's UI language.",

    auditCardTitle: 'Audit and forwarding',
    auditAlwaysOn: 'Auditing itself is always on, written to index=_internal sourcetype=copilot:audit; this card only adds forwarding outlets',
    syslogDesc: 'Optional; RFC 5424 over tcp:// or tls:// (UDP unsupported)',
    webhookDesc: 'Optional; POSTs JSON',
    keepCurrent: 'Leave empty to keep the current value',
    tiCardTitle: 'Threat intelligence lookup',
    tiCardDesc: 'During analysis the AI can send an IP, domain or file hash to an external intel service (such as AbuseIPDB or VirusTotal). Off by default; while it is not configured the tool is unavailable and nothing else is affected.',
    tiEnabled: 'Enabled',
    tiEndpoint: 'Endpoint',
    tiEndpointDesc: 'Must be https. Use {indicator} for the value being looked up, and optionally {kind} (ip / domain / hash).',
    tiAllowedHosts: 'Allowed hosts',
    tiAllowedHostsDesc: 'The endpoint host must be in this comma-separated list. Empty = api.abuseipdb.com, www.virustotal.com, virustotal.com.',
    tiAuthHeader: 'Auth header',
    tiAuthHeaderDesc: 'HTTP header that carries the API key, such as Key (AbuseIPDB) or x-apikey (VirusTotal).',
    tiApiKey: 'API key',
    tiApiKeyDesc: 'Stored in Splunk credential storage. Re-enter it when you change the endpoint, hosts or auth header.',
    tiCloudEgress: 'Allow in cloud masking mode',
    tiCloudEgressDesc: 'By default indicators leave only in private or air-gapped masking mode. Turn this on to also send them in cloud mode.',
    tlsVerify: 'TLS verification',
    auditSyslogUrl: 'Syslog URL',
    auditWebhookUrl: 'Webhook URL',
    auditWebhookHeaders: 'Webhook headers',
    tlsVerifyDesc: 'Applies to the webhook and tls:// syslog sinks',
    tlsDefault: 'Default (verify)',
    tlsOn: 'Verify',
    tlsOff: "Don't verify",

    versionCardTitle: 'Version',
    versionCurrent: 'Current version',
    versionBuild: 'Build',
    versionHow: 'New versions are downloaded from the public GitHub Release and installed only after the signature checks out. Settings and the knowledge base live in local/ and the KV store and survive the upgrade.',
    updateField: 'Online update',
    updateLatest: 'Up to date',
    updateFound: 'Version {version} available',
    updateCheckFailed: 'Update check failed',
    updateAction: 'Update to {version}',
    updateDownloading: 'Downloading {pct}%',
    updateBackingUp: 'Backing up the current version…',
    updateInstalling: 'Installing…',
    updateInstalled: '{version} is installed and takes effect after Splunk restarts.',
    updateRestart: 'Restart Splunk now',
    updateRestartTitle: 'Restart Splunk now?',
    updateRestartBody: 'A restart usually takes 1–3 minutes. Nobody can use Splunk meanwhile, and running searches are interrupted.',
    updateRestarting: 'Splunk is restarting. This page reloads when it is back…',
    updateBackupNote: 'The previous version was backed up to {path}. To roll back, upload that file from Manage Apps.',
    updateBlockedCloud: 'Splunk Cloud is not supported yet: the in-app online update would not pass Cloud vetting.',
    updateBlockedShc: 'This is a search head cluster member; apps come from the deployer. Update on the deployer.',
    updateBlockedSplunkbase: 'This package is distributed through Splunkbase, so in-app update is off. Splunk flags new versions under Manage Apps; update from there.',
    updateRetry: 'Retry',
    updatePendingRestart: 'Restart pending',
    notesTitle: "What's new",
    notesPrecautions: 'Before you upgrade',
    notesMissing: 'No release notes available',
    updateConfirmTitle: 'Update from {from} to {to}',
    updateConfirmBody: 'The current version is backed up before the new one is installed. Splunk must restart for the update to take effect.',
    historyTitle: 'Update history',
    historyAll: 'View all versions',
    historyFromTo: '{from} → {to}',
    historySuccess: 'Succeeded',
    historyFailed: 'Failed',
    historyRolledBack: 'Rolled back',
    historyMeta: 'By: {user} · Method: {method}',
    historyOnline: 'Online',
    historyPackage: 'Offline package or command line',
    historyStill: 'Still on version {version}.',
    noticeTitle: 'Updated from {from} to {to}',
    noticeDesc: 'You can read this again under Settings → Update history.',
    noticeOk: 'Got it',

    unsavedChanges: 'Unsaved changes',
    discard: 'Discard',
    saveAndApply: 'Save and apply',

    secMcp: 'MCP access',
    mcpCardTitle: 'MCP access',
    mcpCardDesc: 'Expose the read-only tools (indexes / fields / read-only SPL / knowledge base / assets / threat intel) and investigate, triage, explain, NL→SPL to external agents (Claude Desktop, Cursor, your own agents). MCP Streamable HTTP with bearer tokens.',
    mcpEnabled: 'Enable MCP server',
    mcpEnabledDesc: 'Takes effect immediately: enabling starts the long-lived process, disabling stops it. Listens on 127.0.0.1 by default; put a TLS proxy in front for remote clients.',
    mcpPort: 'Port',
    mcpApplyPort: 'Apply port',
    mcpSearchAccount: 'Search account',
    mcpSearchAccountDesc: 'The index tools (run_spl, list_indexes, list_sourcetypes, get_fields) run as this low-privilege Splunk account, whose index permissions splunkd enforces. Give it only copilot_use and read access to the indexes you want to expose. Until it is set these tools are disabled; the KB / asset / LLM tools are unaffected. The token is a Splunk auth token created for the account; write-only, never shown back.',
    mcpSearchAccountName: 'Account name',
    mcpSearchToken: 'Auth token',
    mcpSearchSave: 'Save account',
    mcpSearchOn: 'Configured',
    mcpSearchOff: 'Not set',
    mcpSearchWarn: 'No search account configured: run_spl and the other index tools are disabled.',
    mcpBindWarn: 'Listening on {bind}: MCP is plain HTTP, so tokens and results cross the network unencrypted. Put a TLS reverse proxy in front, or bind 127.0.0.1.',
    mcpStatus: 'Process',
    mcpAlive: 'Running',
    mcpDown: 'Not responding',
    mcpOff: 'Disabled',
    mcpTokens: 'Access tokens',
    mcpTokensDesc: 'Each token is pinned to a role tier: viewer reads and generates SPL, analyst can investigate / triage, admin everything. The token is shown once at issue time; revocation is immediate.',
    mcpTokenName: 'Name',
    mcpTokenRole: 'Role',
    mcpIssue: 'Issue',
    mcpRevoke: 'Revoke',
    mcpRevoked: 'Revoked',
    mcpRevokeTitle: 'Revoke token "{name}"?',
    mcpRevokeBody: 'Clients using this token stop working immediately. This can\'t be undone.',
    mcpNoTokens: 'No tokens yet.',
    mcpNewToken: 'New token (shown once — copy it now)',
    mcpNewTokenDesc: 'It cannot be retrieved after you dismiss this; if lost, revoke and issue a new one.',
    mcpCalls: 'calls',
    mcpLastUsed: 'last used',
    mcpNever: 'never',
    mcpExamples: 'Client examples',
    mcpAdvanced: 'Advanced',
    mcpExamplesDesc: 'Replace <TOKEN> with a token issued above. If Splunk is not on this machine, replace 127.0.0.1 with your proxy address (the proxy must terminate TLS: MCP itself speaks plain HTTP).',
    mcpSaved: 'Saved',
    roleViewer: 'viewer (read-only)',
    roleAnalyst: 'analyst (investigate / triage)',
    roleAdmin: 'admin (everything)',
  },
} satisfies Bundle<SettingsKey>
