// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** AI 配置页。样板见 `shell.ts` 开头。 */
export type AiSettingsKey =
  | 'title'
  | 'secOverview'
  | 'secRouting'
  | 'secChain'
  | 'chainTitle'
  | 'chainLocked'
  | 'chainPaused'
  | 'chainEmpty'
  | 'chainDescOk'
  | 'chainDescFailing'
  | 'chainActive'
  | 'chainFailing'
  | 'chainFailingOne'
  | 'chainLastOk'
  | 'chainNeverCalled'
  | 'actTitle'
  | 'actCalls'
  | 'actCallsUnit'
  | 'actFailed'
  | 'actAdminOnly'
  | 'actAuditOff'
  | 'actNoCalls'
  | 'secEmbedding'
  // 概览三张卡
  | 'ovLoading'
  | 'ovAvailability'
  | 'ovNoCallsYet'
  | 'ovFailingN'
  | 'ovAllOk'
  | 'ovEnabledOf'
  | 'ovP95'
  | 'ovTotalFailures'
  | 'ovTotalDesc'
  | 'ovLastFailure'
  | 'ovNoRecord'
  // 模型路由
  | 'prSaved'
  | 'prConfirmRemove'
  | 'prTitle'
  | 'prDesc'
  | 'prReload'
  | 'prEmpty'
  | 'prAdd'
  | 'prSaving'
  | 'prSaveReload'
  | 'prUnsaved'
  | 'prDisabled'
  | 'prNoKey'
  | 'prFailing'
  | 'prFailingOne'
  | 'prOk'
  | 'prUnnamed'
  | 'prNoModel'
  | 'prNoBaseUrl'
  | 'prEnableAria'
  | 'prThisProvider'
  | 'prCollapse'
  | 'prExpand'
  | 'prRemove'
  | 'prRemoveAria'
  | 'prFieldKind'
  | 'prKindAria'
  | 'prOpenaiCompatible'
  | 'prFieldApiVersion'
  | 'prFieldDeployment'
  | 'prFieldModel'
  | 'prDeploymentPlaceholder'
  | 'prModelPlaceholder'
  | 'prKeyPasteNew'
  | 'prKeyKeep'
  | 'prKeyRequired'
  | 'prFieldTags'
  | 'prTagsPlaceholder'
  | 'prFieldTimeout'
  | 'prFieldReasoning'
  | 'prReasoningHint'
  | 'prReasoningAuto'
  | 'prReasoningOff'
  | 'prReasoningLow'
  | 'prReasoningHigh'
  | 'prLastError'
  // 向量模型
  | 'emEnabled'
  | 'emDisabled'
  | 'emMisconfigured'
  | 'emOkDims'
  | 'emErrTest'
  | 'emSavedDims'
  | 'emTitle'
  | 'emDesc'
  | 'emFieldModelId'
  | 'emRequired'
  | 'emReuseChatEndpoint'
  | 'emKeyKeep'
  | 'emKeyReuse'
  | 'emFieldDims'
  | 'emDimsDesc'
  | 'emFieldMaxChars'
  | 'emMaxCharsDesc'
  | 'emFieldEnable'
  | 'emDimsMismatch'
  | 'emCannotSaveYet'
  | 'emTestConnection'

export const aiSettingsCopy = {
  zh: {
    title: 'AI 配置',
    secOverview: '模型运行概览',
    secRouting: '模型路由',
    secChain: '故障转移链与调用活动',
    chainTitle: '故障转移链',
    chainLocked: '企业版才切换',
    chainPaused: '许可失效，暂不切换',
    chainEmpty: '还没有配置 provider。',
    chainDescOk: '{n} 个已启用，按顺序故障转移；全部正常。',
    chainDescFailing: '{n} 个已启用，{f} 个正在连续失败。',
    chainActive: '当前在用',
    chainFailing: '连续失败 {n} 次',
    chainFailingOne: '连续失败 {n} 次',
    chainLastOk: '上次成功 {when}',
    chainNeverCalled: '还没调用过',
    actTitle: '调用活动（过去 24 小时）',
    actCalls: '调用',
    actCallsUnit: '次',
    actFailed: '失败',
    actAdminOnly: '仅管理员可见',
    actAuditOff: '读不到审计事件（index=_internal sourcetype=copilot:audit）',
    actNoCalls: '这段时间没有调用',
    secEmbedding: '向量与嵌入',

    ovLoading: '正在读取 provider 状态…',
    ovAvailability: '模型可用率',
    ovNoCallsYet: '本次启动后还没调用',
    ovFailingN: '{n} 个在报错',
    ovAllOk: '全部正常',
    ovEnabledOf: '{enabled} / {total} 个 provider 启用中 · 计数存 KV，随「清空健康记录」归零',
    ovP95: 'p95 耗时',
    ovTotalFailures: '累计失败',
    ovTotalDesc: '累计值（KV copilot_llm_health），不随时间窗变',
    ovLastFailure: '最近一次失败',
    ovNoRecord: '没有记录',

    prSaved: '已保存并重载',
    prConfirmRemove: '确定移除该 provider？保存后会从 copilot.conf 中删除。',
    prTitle: '模型路由',
    prDesc: '按列表顺序故障转移',
    prReload: '重载',
    prEmpty:
      '列表为空。主 provider 读不到 copilot.conf [llm]；替换 provider 的顺序是：先「新增 provider」把新的填好，再删掉旧的，最后保存。',
    prAdd: '新增 provider',
    prSaving: '保存中',
    prSaveReload: '保存并重载',
    prUnsaved: '未保存',
    prDisabled: '已停用',
    prNoKey: '缺 Key',
    prFailing: '失败 {n}',
    prFailingOne: '失败 {n}',
    prOk: '正常',
    prUnnamed: '（未命名）',
    prNoModel: '未填模型',
    prNoBaseUrl: '未填 base url',
    prEnableAria: '启用 {name}',
    prThisProvider: '这个 provider',
    prCollapse: '收起设置',
    prExpand: '展开设置',
    prRemove: '移除',
    prRemoveAria: '移除 {name}',
    prFieldKind: '类型',
    prKindAria: 'provider 类型',
    prOpenaiCompatible: 'OpenAI 兼容接口',
    prFieldApiVersion: 'API 版本',
    prFieldDeployment: '部署名（不是模型名）',
    prFieldModel: '模型',
    prDeploymentPlaceholder: 'deployment 名称',
    prModelPlaceholder: '如 gpt-4o-mini、deepseek-chat，或方舟 endpoint id',
    prKeyPasteNew: '粘贴新 key',
    prKeyKeep: '已存有 key，留空保留',
    prKeyRequired: '尚未设置 key，必填',
    prFieldTags: '标签',
    prTagsPlaceholder: 'primary,cloud（逗号分隔）',
    prFieldTimeout: '超时',
    prFieldReasoning: '思考模式',
    prReasoningHint: '思考模型（豆包 / GPT-5 / Claude / Qwen3 等）先推理再作答。本产品每次调用都是定格式 JSON，思考换不来准确率，只换来约 5 倍时延（豆包实测 29 秒 → 6 秒），所以默认关。「跟随模型默认」不发参数；只要最准选「高」。方舟上的 Kimi / DeepSeek / GLM / MiniMax 不认这个参数，一律不发。',
    prReasoningAuto: '跟随模型默认',
    prReasoningOff: '关闭（推荐）',
    prReasoningLow: '低',
    prReasoningHigh: '高',
    prLastError: '最后一次调用失败：{err}',

    emEnabled: '知识库已启用',
    emDisabled: '未配置',
    emMisconfigured: '配置有误',
    emOkDims: '连通，维度 {dims}',
    emErrTest: '测试失败',
    emSavedDims: '已保存，维度 {dims}',
    emTitle: '知识库向量模型（Embedding）',
    emDesc: '测试连通后保存即启用知识库',
    emFieldModelId: '模型 ID',
    emRequired: '必填',
    emReuseChatEndpoint: '留空复用聊天模型端点',
    emKeyKeep: '留空保留现有 key',
    emKeyReuse: '留空复用聊天模型 key',
    emFieldDims: '向量维度',
    emDimsDesc: '测试连接后回填',
    emFieldMaxChars: '单条输入上限（字符）',
    emMaxCharsDesc: '超长文本先截断再向量化。512 token 的本地模型（bge 等）建议约 500。留空 = 8000。只改这一项不用重新测试连接。',
    emFieldEnable: '启用',
    emDimsMismatch: '现有 KB 索引是 {kbDims} 维，当前模型是 {dims} 维。保存会被服务端拒绝，得先重建索引。',
    emCannotSaveYet: '测试通过前无法保存',
    emTestConnection: '测试连接',
  },
  en: {
    title: 'AI settings',
    secOverview: 'Model activity',
    secRouting: 'Model routing',
    secChain: 'Failover chain and call activity',
    chainTitle: 'Failover chain',
    chainLocked: 'Enterprise only',
    chainPaused: 'Paused: license problem',
    chainEmpty: 'No providers configured yet.',
    chainDescOk: '{n} enabled, tried in order; all healthy.',
    chainDescFailing: '{n} enabled, {f} failing consecutively.',
    chainActive: 'In use',
    chainFailing: '{n} consecutive failures',
    chainFailingOne: '1 consecutive failure',
    chainLastOk: 'last success {when}',
    chainNeverCalled: 'never called',
    actTitle: 'Call activity (last 24 hours)',
    actCalls: 'Calls',
    actCallsUnit: 'calls',
    actFailed: 'Failed',
    actAdminOnly: 'Admins only',
    actAuditOff: "Couldn't read audit events (index=_internal sourcetype=copilot:audit)",
    actNoCalls: 'No calls in this window',
    secEmbedding: 'Vectors and embeddings',

    ovLoading: 'Reading provider status…',
    ovAvailability: 'Model availability',
    ovNoCallsYet: 'No calls since this start',
    ovFailingN: '{n} failing',
    ovAllOk: 'All healthy',
    ovEnabledOf: '{enabled} of {total} providers enabled · counters live in KV store',
    ovP95: 'p95 latency',
    ovTotalFailures: 'Failures since start',
    ovTotalDesc: 'Cumulative (KV copilot_llm_health); does not follow the time window',
    ovLastFailure: 'Last failure',
    ovNoRecord: 'no record',

    prSaved: 'Saved and reloaded',
    prConfirmRemove: 'Remove this provider? Saving deletes it from the copilot.conf.',
    prTitle: 'Model routing',
    prDesc: 'Failover follows the list order',
    prReload: 'Reload',
    prEmpty:
      'The list is empty. Saving an empty list makes every LLM call fail. To replace a provider: add the new one first, then delete the old one, then save.',
    prAdd: 'Add a provider',
    prSaving: 'Saving',
    prSaveReload: 'Save and reload',
    prUnsaved: 'unsaved',
    prDisabled: 'disabled',
    prNoKey: 'no key',
    prFailing: '{n} failures',
    prFailingOne: '1 failure',
    prOk: 'healthy',
    prUnnamed: '(unnamed)',
    prNoModel: 'no model',
    prNoBaseUrl: 'no base url',
    prEnableAria: 'Enable {name}',
    prThisProvider: 'this provider',
    prCollapse: 'Collapse the settings',
    prExpand: 'Expand the settings',
    prRemove: 'Remove',
    prRemoveAria: 'Remove {name}',
    prFieldKind: 'Kind',
    prKindAria: 'Provider kind',
    prOpenaiCompatible: 'OpenAI-compatible endpoint',
    prFieldApiVersion: 'API version',
    prFieldDeployment: 'Deployment name (not the model name)',
    prFieldModel: 'Model',
    prDeploymentPlaceholder: 'deployment name',
    prModelPlaceholder: 'e.g. gpt-4o-mini, deepseek-chat, or an Ark endpoint id',
    prKeyPasteNew: 'Paste a new key',
    prKeyKeep: 'A key is stored — leave empty to keep it',
    prKeyRequired: 'No key set yet — required',
    prFieldTags: 'Tags',
    prTagsPlaceholder: 'primary,cloud (comma-separated)',
    prFieldTimeout: 'Timeout',
    prFieldReasoning: 'Thinking mode',
    prReasoningHint: 'Reasoning models (Doubao / GPT-5 / Claude / Qwen3 …) think before answering. Every call this product makes has a fixed JSON shape, so thinking buys no accuracy — only ~5× latency (Doubao measured 29 s → 6 s) — hence Off by default. "Model default" sends no parameter; pick "High" only if accuracy is all that matters. Kimi / DeepSeek / GLM / MiniMax on Ark reject the parameter and never get it.',
    prReasoningAuto: 'Model default',
    prReasoningOff: 'Off (recommended)',
    prReasoningLow: 'Low',
    prReasoningHigh: 'High',
    prLastError: 'Last call failed: {err}',

    emEnabled: 'Runbooks enabled',
    emDisabled: 'Not configured',
    emMisconfigured: 'Misconfigured',
    emOkDims: 'Reachable, {dims} dimensions',
    emErrTest: 'Test failed',
    emSavedDims: 'Saved, {dims} dimensions',
    emTitle: 'Runbook embedding model',
    emDesc: 'Test the connection, then save to enable runbooks',
    emFieldModelId: 'Model ID',
    emRequired: 'Required',
    emReuseChatEndpoint: 'Leave empty to reuse the chat model endpoint',
    emKeyKeep: 'Leave empty to keep the current key',
    emKeyReuse: 'Leave empty to reuse the chat model key',
    emFieldDims: 'Vector dimensions',
    emDimsDesc: 'Filled in after a connection test',
    emFieldMaxChars: 'Max input length (characters)',
    emMaxCharsDesc: 'Longer texts are cut to this length before embedding. For 512-token local models (bge etc.) use about 500. Blank = 8000. Changing only this field needs no new connection test.',
    emFieldEnable: 'Enable',
    emDimsMismatch:
      'The existing KB index is {kbDims}-dimensional and this model is {dims}. The server would refuse the save — rebuild the index first.',
    emCannotSaveYet: 'Cannot save until the test passes',
    emTestConnection: 'Test connection',
  },
} satisfies Bundle<AiSettingsKey>
