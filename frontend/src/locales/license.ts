// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 产品激活页。样板见 `shell.ts` 开头。 */
export type LicenseKey =
  | 'title'
  | 'descUnactivated'
  | 'productDetail'
  | 'currentNoEe'
  | 'stUnactivated'
  | 'stValid'
  | 'stExpiring'
  | 'stGrace'
  | 'stExpired'
  | 'stRevoked'
  | 'stInvalid'
  | 'stHeartbeatLost'
  | 'stUnknown'
  | 'errStatus'
  | 'errNeedAdmin'
  | 'errFingerprintUnavailable'
  | 'errPasteKey'
  | 'errFileTooLarge'
  | 'errNoToken'
  | 'errReadFile'
  | 'secMode'
  | 'modeOnline'
  | 'modeOffline'
  | 'secSwap'
  | 'secDeactivate'
  | 'deactivateHint'
  | 'confirmDeactivate'
  | 'deactivate'
  | 'secStatus'
  | 'secReactivate'
  | 'secActivate'
  | 'secBinding'
  | 'noticeHeartbeatTitle'
  | 'noticeHeartbeatDesc'
  | 'noticeNodeLimitTitle'
  | 'noticeNodeLimitDesc'
  | 'noticeNodeLimitGraceDesc'
  | 'noticeExpiredTitle'
  | 'noticeExpiredDesc'
  | 'noticeRevokedTitle'
  | 'noticeRevokedDesc'
  | 'noticeInvalidTitle'
  | 'noticeInvalidDesc'
  | 'noticeHostMismatchTitle'
  | 'noticeHostMismatchDesc'
  | 'slotsTitle'
  | 'slotsDesc'
  | 'slotsThisHost'
  | 'fieldLicenseId'
  | 'fieldType'
  | 'fieldExpiry'
  | 'fieldLastHeartbeat'
  | 'fieldReason'
  | 'fieldFeatures'
  | 'secOverview'
  | 'secDetail'
  | 'kpiStatus'
  | 'kpiNoType'
  | 'kpiExpiry'
  | 'kpiNoExpiry'
  | 'expiredDays'
  | 'expiredDaysOne'
  | 'daysLeft'
  | 'daysLeftOne'
  | 'renewSoon'
  | 'kpiFeatures'
  | 'featuresWildcardLabel'
  | 'featuresPerIdLabel'
  | 'featuresAll'
  | 'featureAllBadge'
  | 'featureWildcardTitle'
  | 'featuresLegacyLabel'
  | 'featureLegacyTitle'
  | 'featuresAllButLocked'
  | 'featuresLockedHere'
  | 'featureLockedTitle'
  | 'sealedLockedHint'
  | 'sealedLockedHintOffline'
  | 'sealedLockedHintUnknown'
  | 'sealedLockedHintNoFingerprint'
  | 'secUsage'
  | 'factDaysLeft'
  | 'metricSeats'
  | 'metricSeatsDesc'
  | 'metricSeatsOver'
  | 'seatsUnlimited'
  | 'edition_community'
  | 'edition_trial'
  | 'edition_enterprise'
  | 'secEditions'
  | 'cmpTitle'
  | 'cmpDesc'
  | 'cmpFeature'
  | 'cmpCurrent'
  | 'cmpTrialing'
  | 'cmpIncluded'
  | 'cmpNotIncluded'
  | 'cmpBase'
  | 'cmpModelCalls'
  | 'cmpUnlimited'
  | 'cardPasteTitle'
  | 'cardUploadTitle'
  | 'uploadFile'
  | 'keyPlaceholder'
  | 'loadedFile'
  | 'loadedId'
  | 'loadedExpires'
  | 'removeFile'
  | 'activate'
  | 'activating'
  | 'fingerprintTitle'
  | 'copyFingerprint'
  | 'okCopiedFingerprint'
  | 'errCopyFingerprint'
  | 'keyLabel'
  | 'termsAgree'
  | 'termsLink'
  | 'termsTitle'
  | 'termsClose'
  | 'trialTitle'
  | 'trialBadge'
  | 'trialDesc'
  | 'trialApply'
  | 'obTitle'
  | 'obBadge'
  | 'obDone'
  | 'obDismiss'
  | 'obShow'
  | 'obLlm'
  | 'obLlmHint'
  | 'obLicense'
  | 'obLicenseHint'
  | 'obWhitelist'
  | 'obWhitelistHint'
  | 'obDemo'
  | 'obDemoHint'
  | 'obDemoSeeded'
  | 'obDemoSeededOne'
  | 'obDemoSeed'
  | 'obDemoRemove'
  | 'obDemoSeeding'
  | 'obDemoOkSeeded'
  | 'obDemoOkRemoved'
  | 'obAsk'
  | 'obAskHint'
  | 'obUnknown'
  | 'obGo'

export const licenseCopy = {
  zh: {
    title: '产品激活',
    descUnactivated: '当前状态：{status}。没有许可就是开源版：查询、分诊、调查、检测规则、平台体检、手动报表等都能用，不限用户数；自主调查、事件报告、定时报表和各项集成需要企业版许可。',
    productDetail: '查看产品详情',
    currentNoEe: '当前：开源版。这份构建不含企业版功能；要使用企业版，请安装官方安装包，再在这里激活。',

    stUnactivated: '未激活',
    stValid: '有效',
    stExpiring: '即将到期',
    stGrace: '宽限期内',
    stExpired: '已过期',
    stRevoked: '已吊销',
    stInvalid: '无效',
    stHeartbeatLost: '心跳丢失',
    stUnknown: '状态未知',

    errStatus: '无法获取 license 状态：{detail}',
    errNeedAdmin: '需要管理员权限',
    errFingerprintUnavailable: '本机读不出硬件指纹（容器里没有 machine-id）；离线证无法绑定到这台机器，请在宿主机或有稳定 machine-id 的实例上激活。',
    errPasteKey: '请粘贴 license key',
    errFileTooLarge: '文件过大，请确认选择的是 license token 文件（.lic / .txt / .json）。',
    errNoToken: '未在文件中找到 license token，请检查文件，或直接粘贴密钥。',
    errReadFile: '读取文件失败，请重试或直接粘贴。',

    secMode: '激活方式',
    modeOnline: '在线激活',
    modeOffline: '离线激活',
    secSwap: '更换或续期',
    secDeactivate: '撤销激活',
    deactivateHint: '撤销后回到未激活状态，可以重新激活。',
    confirmDeactivate: '确认撤销',
    deactivate: '撤销当前 license',
    secStatus: '许可证状态',
    secReactivate: '重新激活',
    secActivate: '激活',
    secBinding: '主机绑定',

    noticeHeartbeatTitle: '联系不上许可服务器',
    noticeHeartbeatDesc:
      '许可证仍在有效期内，但本机联系不上许可服务器的时间超过了离线宽限期，企业版功能已暂停。请检查本机到许可服务器的网络，连上后会自动恢复。',
    noticeNodeLimitTitle: '许可节点已用满',
    noticeNodeLimitDesc:
      '许可服务器拒绝激活本机：这份许可的 {n} 个节点已用满（搜索头集群的每个成员各算一个节点）。请联系技术支持提高上限，或注销一台不再使用的主机。',
    noticeNodeLimitGraceDesc:
      '许可服务器拒绝了本机：这份许可的 {n} 个节点已用满。宽限期结束后，本机的付费功能将停用——请注销一台不再使用的主机，或联系技术支持提高上限。',
    noticeExpiredTitle: '许可证已过期',
    noticeExpiredDesc: '当前许可证已超过有效期。请联系销售续期后，粘贴新的 license key 重新激活。',
    noticeRevokedTitle: '许可证已被吊销',
    noticeRevokedDesc: '该许可证已被签发方吊销，无法继续使用。请联系销售获取新的 license key 后重新激活。',
    noticeInvalidTitle: '许可证无效',
    noticeInvalidDesc:
      '许可证校验未通过（签名、所属产品或主机绑定不匹配）。请确认粘贴的是与本机绑定的正确 license key 后重新激活。',
    noticeHostMismatchTitle: '离线许可绑定的是另一台主机',
    noticeHostMismatchDesc:
      '这份离线许可的指纹不是本机的，本机的付费功能不可用。搜索头集群里每个成员要各自导入按自己指纹签发的离线许可（在「离线激活」页签复制本机指纹去申请），或改用一份在线集群许可。',
    slotsTitle: '集群成员的离线许可',
    slotsDesc: '每个成员各存一份按自己指纹签发的离线许可，互不覆盖。下表读自未校验的载荷，仅供核对；实际状态以各成员自己的产品激活页为准。',
    slotsThisHost: '本机',

    fieldLicenseId: '许可证 ID',
    fieldType: '类型',
    fieldExpiry: '到期',
    fieldLastHeartbeat: '最后一次心跳',
    fieldReason: '原因',
    fieldFeatures: '功能',

    secOverview: '许可证概览',
    secDetail: '许可证详情',
    kpiStatus: '许可证状态',
    kpiNoType: '未标注类型',
    kpiExpiry: '到期',
    kpiNoExpiry: '没有到期日',
    expiredDays: '已过期 {n} 天',
    expiredDaysOne: '已过期 {n} 天',
    daysLeft: '还剩 {n} 天',
    daysLeftOne: '还剩 {n} 天',
    renewSoon: '该续期了',
    kpiFeatures: '已解锁功能',
    featuresWildcardLabel: '通配符 *（企业版）',
    featuresPerIdLabel: '按 feature id 逐项授权',
    featuresAll: '全部',
    featureAllBadge: '全部功能',
    featureWildcardTitle: '通配符：解锁全部功能（企业版）',
    featuresLegacyLabel: '全部功能（旧版许可）',
    featureLegacyTitle: '旧版许可没有单列功能，全部功能都授予',
    featuresAllButLocked: '全部（{n} 项本机未解锁）',
    featuresLockedHere: '{n} 项在本机未解锁',
    featureLockedTitle: '本机没有这项功能的密钥，暂时用不了',
    sealedLockedHint: '标黄的功能要由许可服务器给本机下发密钥才能运行。本机没拿到节点（例如节点已用满）时，它们在本机打不开；释放一个节点或提高上限、本机激活成功后即可使用。',
    sealedLockedHintOffline: '标黄的功能要靠许可文件里自带的密钥才能运行，这份离线许可没带它们的密钥，所以在本机打不开。请联系供应商重新签发一份带功能密钥的离线许可，再导入即可使用。',
    sealedLockedHintUnknown: '暂时没法检查本机能不能解开标黄的功能，先按未解锁显示。请稍后刷新；一直这样的话，请查看 Splunk 内部日志。',
    sealedLockedHintNoFingerprint: '本机读不到硬件指纹：没有 machine-id 或可用的 MAC，应用保存在 local/rstlic_host_id 的主机 ID 也无法创建、读不出或已损坏。标黄的功能绑定到主机，在本机打不开，刷新也不会好。请给本机配一个固定的 /etc/machine-id（见 INSTALL.md 第 4.2 节 Running Splunk in Docker），或确认应用的 local 目录可写，再刷新本页。',
    secUsage: '用量',
    factDaysLeft: '剩余',
    metricSeats: '用户席位',
    metricSeatsDesc: '有本应用角色的 Splunk 用户 / 许可允许',
    metricSeatsOver: '已超出许可席位，请联系销售增购',
    seatsUnlimited: '不限',
    edition_community: '开源版',
    edition_trial: '试用版',
    edition_enterprise: '企业版',
    secEditions: '版本对比',
    cmpTitle: '版本对比',
    cmpDesc: '同一个安装包，导入许可即原地解锁，不用重装。价格与购买见官网。',
    cmpFeature: '功能',
    cmpCurrent: '当前',
    cmpTrialing: '试用中',
    cmpIncluded: '包含',
    cmpNotIncluded: '不包含',
    cmpBase: '智能查询、SPL 解释、知识库、字段字典、ATT&CK 覆盖、数据接入、脱敏等基础功能',
    cmpModelCalls: '模型调用次数',
    cmpUnlimited: '不限',

    cardPasteTitle: '粘贴或上传 license',
    cardUploadTitle: '上传离线 license',
    uploadFile: '上传 .lic 文件',
    keyPlaceholder: 'ey…（粘贴 license key，或 .lic 文件的全部内容）',
    loadedFile: '已载入 {name}',
    loadedId: '许可 ID {id}',
    loadedExpires: '到期 {date}',
    removeFile: '移除',
    activate: '激活',
    activating: '激活中…',

    fingerprintTitle: '主机指纹',
    copyFingerprint: '复制主机指纹',
    okCopiedFingerprint: '已复制主机指纹',
    errCopyFingerprint: '复制失败，请手动选中复制',
    keyLabel: 'License key',
    termsAgree: '我已阅读并同意',
    termsLink: '企业版商业许可协议 v{version}（英文）',
    termsTitle: '企业版商业许可协议',
    termsClose: '关闭',
    trialTitle: '申请 14 天试用',
    trialBadge: '免费',
    trialDesc: '申请后把控制台里的许可密钥粘贴到下方「在线激活」。',
    trialApply: '到官网申请试用',
    obTitle: '开始使用',
    obBadge: '{done}/{total}',
    obDone: '引导已完成',
    obDismiss: '收起',
    obShow: '展开',
    obLlm: '配置大模型',
    obLlmHint: '在「AI 配置」里填写模型地址、模型名和 API Key，才能用自然语言提问。',
    obLicense: '激活许可（可选）',
    obLicenseHint: '导入企业版许可；不激活就是开源版。',
    obWhitelist: '确认索引白名单',
    obWhitelistHint: '系统设置里限定 AI 能查哪些索引；留空 = 全部可查。',
    obDemo: '灌入演示数据（可选）',
    obDemoHint: '示例告警、日志和规则写入 rst_copilot_demo，随时可删。',
    obDemoSeeded: '已灌入 {n} 条到 {index}',
    obDemoSeededOne: '已灌入 {n} 条到 {index}',
    obDemoSeed: '灌入演示数据',
    obDemoRemove: '删除演示数据',
    obDemoSeeding: '处理中…',
    obDemoOkSeeded: '演示数据已写入',
    obDemoOkRemoved: '演示数据已删除',
    obAsk: '问第一个问题',
    obAskHint: '试试「最近 24 小时最多的告警规则」。',
    obUnknown: '读不到这一步的状态',
    obGo: '去设置',
  },
  en: {
    title: 'License',
    descUnactivated: 'Current status: {status}. Without a license this is the open-source edition: ask, triage, investigation, detection rules, platform check-up, manual reports and the rest work for any number of users; autonomous investigation, incident reports, scheduled reports and the integrations need an Enterprise license.',
    productDetail: 'View product details',
    currentNoEe: 'Current: open-source edition. This build does not include the Enterprise features. To use them, install the official package and activate it here.',

    stUnactivated: 'Not activated',
    stValid: 'Valid',
    stExpiring: 'Expiring soon',
    stGrace: 'In grace period',
    stExpired: 'Expired',
    stRevoked: 'Revoked',
    stInvalid: 'Invalid',
    stHeartbeatLost: 'Heartbeat lost',
    stUnknown: 'Unknown',

    errStatus: 'Could not read the license status: {detail}',
    errNeedAdmin: 'Administrator permission required',
    errFingerprintUnavailable: 'This host has no readable hardware fingerprint (no machine-id inside the container); an offline license cannot be bound here — activate on the host or on an instance with a stable machine-id.',
    errPasteKey: 'Paste a license key',
    errFileTooLarge: 'That file is too large — pick the license token file (.lic / .txt / .json).',
    errNoToken: 'No license token found in that file. Check the file, or paste the key directly.',
    errReadFile: 'Could not read the file. Try again, or paste the key directly.',

    secMode: 'Activation method',
    modeOnline: 'Online',
    modeOffline: 'Offline',
    secSwap: 'Replace or renew',
    secDeactivate: 'Deactivate',
    deactivateHint: 'Deactivating returns to the unactivated state; you can activate again.',
    confirmDeactivate: 'Confirm',
    deactivate: 'Deactivate this license',
    secStatus: 'License status',
    secReactivate: 'Activate again',
    secActivate: 'Activate',
    secBinding: 'Host binding',

    noticeHeartbeatTitle: 'License server unreachable',
    noticeHeartbeatDesc:
      'The license is still within its term, but this host has not reached the license server for longer than the offline grace period, so Enterprise features are paused. Check the network from this host to the license server. They resume automatically once it is reachable.',
    noticeNodeLimitTitle: 'License node limit reached',
    noticeNodeLimitDesc:
      'The license server refused to activate this host: this license’s node limit ({n}) is used up (each search head cluster member counts as a node). Contact support to raise the limit, or deactivate a host that is no longer used.',
    noticeNodeLimitGraceDesc:
      'The license server refused this host: this license’s node limit ({n}) is used up. Paid features on this host stop when the grace period ends unless a node is freed or the limit is raised — deactivate a host that is no longer used, or contact support.',
    noticeExpiredTitle: 'License expired',
    noticeExpiredDesc:
      'This license is past its term. Renew it with sales, then paste the new license key to activate again.',
    noticeRevokedTitle: 'License revoked',
    noticeRevokedDesc:
      'The issuer revoked this license and it can no longer be used. Get a new license key from sales and activate again.',
    noticeInvalidTitle: 'License invalid',
    noticeInvalidDesc:
      'The license did not validate — its signature, product or host binding does not match. Make sure the key you pasted is the one bound to this host, then activate again.',
    noticeHostMismatchTitle: 'Offline license is bound to another host',
    noticeHostMismatchDesc:
      'This offline license carries a different host fingerprint, so paid features are unavailable here. In a search head cluster each member imports its own offline license issued for its fingerprint (copy it from the Offline tab), or use one online cluster license instead.',
    slotsTitle: 'Offline licenses of cluster members',
    slotsDesc: 'Each member keeps its own offline license, issued for its fingerprint; installing one never replaces another. This list is read from the unverified payloads for reference; each member\'s own activation page shows its real status.',
    slotsThisHost: 'This host',

    fieldLicenseId: 'License ID',
    fieldType: 'Type',
    fieldExpiry: 'Expires',
    fieldLastHeartbeat: 'Last heartbeat',
    fieldReason: 'Reason',
    fieldFeatures: 'Features',

    secOverview: 'License overview',
    secDetail: 'License details',
    kpiStatus: 'License status',
    kpiNoType: 'No type recorded',
    kpiExpiry: 'Expires',
    kpiNoExpiry: 'No expiry date',
    expiredDays: 'Expired {n} days ago',
    expiredDaysOne: 'Expired 1 day ago',
    daysLeft: '{n} days left',
    daysLeftOne: '1 day left',
    renewSoon: 'Time to renew',
    kpiFeatures: 'Features unlocked',
    featuresWildcardLabel: 'Wildcard * (enterprise)',
    featuresPerIdLabel: 'Licensed per feature id',
    featuresAll: 'All',
    featureAllBadge: 'All features',
    featureWildcardTitle: 'Wildcard: unlocks every feature (enterprise)',
    featuresLegacyLabel: 'All features (legacy license)',
    featureLegacyTitle: 'A legacy license lists no features; every feature is granted',
    featuresAllButLocked: 'All but {n} on this host',
    featuresLockedHere: 'Locked on this host: {n}',
    featureLockedTitle: 'This host has no key for this feature, so it cannot run here',
    sealedLockedHint: 'Features marked in yellow need a key that the license server issues to this host. While this host holds no node (for example, the node limit is used up) they cannot run here; free a node or raise the limit, and they work once this host is activated.',
    sealedLockedHintOffline: 'Features marked in yellow need a key carried inside the license file. This offline license does not include their keys, so they cannot run on this host. Ask your vendor to reissue the offline license with feature keys, then import it.',
    sealedLockedHintUnknown: 'Could not check whether this host can unlock the features marked in yellow, so they are shown as locked. Refresh later; if this persists, check the Splunk internal logs.',
    sealedLockedHintNoFingerprint: 'This host has no readable hardware fingerprint: it has no machine-id or usable MAC, and the host id the app keeps in local/rstlic_host_id could not be created, could not be read, or is damaged. Features marked in yellow are sealed to a host, so they cannot run here, and refreshing will not change that. Give the host a fixed /etc/machine-id (see INSTALL.md, section 4.2 Running Splunk in Docker) or make sure the local folder of the app is writable, then refresh this page.',
    secUsage: 'Usage',
    factDaysLeft: 'Remaining',
    metricSeats: 'User seats',
    metricSeatsDesc: 'Splunk users with an app role / licensed',
    metricSeatsOver: 'Over the licensed seats; contact sales to add more',
    seatsUnlimited: 'unlimited',
    edition_community: 'Open source',
    edition_trial: 'Trial',
    edition_enterprise: 'Enterprise',
    secEditions: 'Editions',
    cmpTitle: 'Compare editions',
    cmpDesc: 'One install for every edition: importing a license unlocks it in place. Pricing and purchase are on the website.',
    cmpFeature: 'Feature',
    cmpCurrent: 'Current',
    cmpTrialing: 'On trial',
    cmpIncluded: 'Included',
    cmpNotIncluded: 'Not included',
    cmpBase: 'Ask, SPL explain, knowledge base, field dictionary, ATT&CK coverage, data onboarding, masking and every other core feature',
    cmpModelCalls: 'Model calls',
    cmpUnlimited: 'unlimited',

    cardPasteTitle: 'Paste or upload a license',
    cardUploadTitle: 'Upload an offline license',
    uploadFile: 'Upload .lic file',
    keyPlaceholder: 'ey… (paste the license key, or the full contents of a .lic file)',
    loadedFile: 'Loaded {name}',
    loadedId: 'License ID {id}',
    loadedExpires: 'expires {date}',
    removeFile: 'Remove',
    activate: 'Activate',
    activating: 'Activating…',

    fingerprintTitle: 'Host fingerprint',
    copyFingerprint: 'Copy the host fingerprint',
    okCopiedFingerprint: 'Host fingerprint copied',
    errCopyFingerprint: 'Could not copy — select it and copy by hand',
    keyLabel: 'License key',
    termsAgree: 'I have read and agree to the',
    termsLink: 'Commercial License Agreement v{version}',
    termsTitle: 'Commercial License Agreement',
    termsClose: 'Close',
    trialTitle: 'Request a 14-day trial',
    trialBadge: 'Free',
    trialDesc: 'After applying, paste the license key from the console into the Online tab below.',
    trialApply: 'Apply for a trial on reallysec.com',
    obTitle: 'Get started',
    obBadge: '{done}/{total}',
    obDone: 'Onboarding complete',
    obDismiss: 'Collapse',
    obShow: 'Expand',
    obLlm: 'Configure the model',
    obLlmHint: 'Endpoint, model name and API key under AI settings, so you can ask in plain language.',
    obLicense: 'Activate a license (optional)',
    obLicenseHint: 'Import an Enterprise license; without one it runs as the open-source edition.',
    obWhitelist: 'Confirm the index allowlist',
    obWhitelistHint: 'System settings limit which indexes the AI may query; empty means all.',
    obDemo: 'Load demo data (optional)',
    obDemoHint: 'Sample alerts, logs and rules in rst_copilot_demo; removable any time.',
    obDemoSeeded: '{n} events loaded into {index}',
    obDemoSeededOne: '1 event loaded into {index}',
    obDemoSeed: 'Load demo data',
    obDemoRemove: 'Remove demo data',
    obDemoSeeding: 'Working…',
    obDemoOkSeeded: 'Demo data loaded',
    obDemoOkRemoved: 'Demo data removed',
    obAsk: 'Ask your first question',
    obAskHint: 'Try "top alert rules in the last 24 hours".',
    obUnknown: "This step's status could not be read",
    obGo: 'Open',
  },
} satisfies Bundle<LicenseKey>
