// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 处置手册页。样板见 `shell.ts` 开头。 */
export type KbKey =
  | 'embeddingBusy'
  | 'title'
  | 'embedNotConfigured'
  | 'upload'
  | 'uploadDialogTitle'
  | 'tabDocs'
  | 'tabSearch'
  | 'confirmDelete'
  | 'confirmDeleteOne'
  | 'okDeleted'
  | 'errDelete'
  | 'untitled'
  | 'chunkCount'
  | 'chunkCountOne'
  | 'deleteDoc'
  | 'secDocsOverview'
  | 'secDocsList'
  | 'docsListTitle'
  | 'kpiDocs'
  | 'kpiChunks'
  | 'kpiNewestNoTs'
  | 'kpiNewest'
  | 'emptyTitle'
  | 'emptyDesc'
  | 'uploadFirst'
  | 'errTitleBodyRequired'
  | 'fieldTitle'
  | 'titlePlaceholder'
  | 'fieldBody'
  | 'bodyPlaceholder'
  | 'chunkEstimate'
  | 'fieldMetadata'
  | 'advanced'
  | 'metaKeyPlaceholder'
  | 'metaValuePlaceholder'
  | 'metaKeyAria'
  | 'metaValueAria'
  | 'metaRemove'
  | 'metaRemoveAria'
  | 'addField'
  | 'uploadedChunks'
  | 'uploadedChunksOne'
  | 'submitEmbedding'
  | 'similarity'
  | 'secSearchForm'
  | 'searchPlaceholder'
  | 'searchAria'
  | 'clear'
  | 'topKAria'
  | 'topK'
  | 'searching'
  | 'searchAction'
  | 'noHitsTitle'
  | 'noHitsDesc'
  | 'secHits'
  | 'hitsTitle'
  | 'hitsDesc'
  | 'hitsDescOne'
  | 'expandFull'
  | 'timeUnknown'
  /* 「刚刚 / N 分钟前」那四档在 common.ts，和查询历史共用。 */
  | 'monthsAgo'
  /* 同步 Splunk 对象卡 */
  | 'syncTitle'
  | 'syncDesc'
  | 'syncKind_savedsearches'
  | 'syncKind_lookups'
  | 'syncKind_macros'
  | 'syncKind_datamodels'
  | 'syncKind_dashboards'
  | 'syncKind_eventtypes'
  | 'syncNow'
  | 'syncRunning'
  | 'syncClear'
  | 'syncConfirmClear'
  | 'syncOkCleared'
  | 'syncErrClear'
  | 'syncResult'
  | 'syncLastNever'
  | 'syncLast'
  | 'syncScheduledOn'
  | 'syncScheduledOff'
  | 'syncNoKinds'
  | 'sourceObject'
  | 'tabSolutions'
  | 'sourceCorrection'
  | 'filterCorrections'
  | 'solDesc'
  | 'solCount'
  | 'solEmptyTitle'
  | 'solEmptyDesc'
  | 'solColQuestion'
  | 'solColHits'
  | 'solColUses'
  | 'solColLastUsed'
  | 'solColEnabled'
  | 'solNever'
  | 'solTryHome'
  | 'solConfirmDelete'
  | 'solConfirmDeleteBody'
  | 'filterSource'
  | 'filterAll'
  | 'filterManual'
  | 'filterObjects'

export const kbCopy = {
  zh: {
    embeddingBusy: '正在 embedding…',
    title: '处置手册',
    embedNotConfigured: '处置手册未启用，请联系管理员在服务端开启向量模型',
    upload: '上传文档',
    uploadDialogTitle: '上传新文档',
    tabDocs: '文档库',
    tabSearch: '检索测试',

    syncTitle: '同步 Splunk 对象',
    syncDesc: '生成 SPL 时优先用同步进来的对象，而不是猜字段名。重复同步只更新变过的。',
    syncKind_savedsearches: '保存搜索',
    syncKind_lookups: 'Lookup（含字段与样例）',
    syncKind_macros: '宏',
    syncKind_datamodels: '数据模型',
    syncKind_dashboards: '仪表盘面板搜索',
    syncKind_eventtypes: '事件类型',
    syncNow: '立即同步',
    syncRunning: '同步中…',
    syncClear: '清除已同步对象',
    syncConfirmClear: '删除知识库里所有来自 Splunk 对象的条目？手动上传的文档不受影响。',
    syncOkCleared: '已清除同步进来的对象',
    syncErrClear: '清除失败，同步进来的对象还在',
    syncResult: '新增 {added} · 更新 {updated} · 未变 {unchanged} · 移除 {removed}（{ms} ms）',
    syncLastNever: '还没同步过',
    syncLast: '上次同步 {when}',
    syncScheduledOn: '定时：每 {h} 小时（copilot.conf [kb_sync]）',
    syncScheduledOff: '定时同步未开启（copilot.conf [kb_sync] enabled=1）',
    syncNoKinds: '至少勾一类对象',
    sourceObject: 'Splunk 对象',
    sourceCorrection: '对话纠错',
    filterCorrections: '纠错条目',
    tabSolutions: '解法库',
    solDesc: '首页跑出过数据的问题与 SPL，自动入库，相似问题自动作参考',
    solCount: '{n} 条 · 启用 {enabled}',
    solEmptyTitle: '还没有已验证的解法',
    solEmptyDesc: '在首页问一个问题并跑出结果后，它会自动出现在这里。',
    solColQuestion: '问题',
    solColHits: '命中',
    solColUses: '参考次数',
    solColLastUsed: '最近参考',
    solColEnabled: '启用',
    solNever: '未参考过',
    solTryHome: '在首页试跑',
    solConfirmDelete: '删除解法「{q}」？',
    solConfirmDeleteBody: '删除后不能恢复，这条问法也不会再作为示例参考。',
    filterSource: '来源',
    filterAll: '全部',
    filterManual: '手动上传',
    filterObjects: 'Splunk 对象',

    confirmDelete: '删除「{name}」？这会移除 {n} 个内容片段，此操作不可撤销。',
    confirmDeleteOne: '删除「{name}」？这会移除 {n} 个内容片段，此操作不可撤销。',
    okDeleted: '已删除「{name}」',
    errDelete: '删除失败，已回退到服务端的状态',
    untitled: '（无标题）',
    chunkCount: '{n} 个片段',
    chunkCountOne: '{n} 个片段',
    deleteDoc: '删除 {name}',

    secDocsOverview: '文档库概览',
    secDocsList: '文档列表',
    docsListTitle: '文档',
    kpiDocs: '文档',
    kpiChunks: '内容片段',
    kpiNewestNoTs: '没有时间戳',
    kpiNewest: '最近入库',

    emptyTitle: '还没有手册',
    emptyDesc: '上传第一篇文档，AI 分析时会自动引用。',
    uploadFirst: '上传第一篇',

    errTitleBodyRequired: '标题和正文都不能为空',
    fieldTitle: '标题',
    titlePlaceholder: '例如：勒索软件应急手册 v3',
    fieldBody: '正文',
    bodyPlaceholder: '粘贴 Markdown 或纯文本，建议 5–20k 字符。',
    chunkEstimate: '约 {chunks} 个片段 · {chars} 字符',
    advanced: '高级',
    fieldMetadata: '元数据',
    metaKeyPlaceholder: 'key（如 source）',
    metaValuePlaceholder: 'value（如 internal-wiki）',
    metaKeyAria: '元数据 {i} 的键',
    metaValueAria: '元数据 {i} 的值',
    metaRemove: '移除',
    metaRemoveAria: '移除元数据 {i}',
    addField: '添加字段',
    uploadedChunks: '已上传 · {n} 个片段 · 即将跳转到文档库…',
    uploadedChunksOne: '已上传 · {n} 个片段 · 即将跳转到文档库…',
    submitEmbedding: '提交并 embedding',

    similarity: '相似度 {score}',
    secSearchForm: '检索条件',
    searchPlaceholder: '输入一个问题，看手册里命中哪些内容…',
    searchAria: '检索问题',
    clear: '清空',
    topKAria: '返回条数',
    topK: '取前 {n} 条',
    searching: '检索中',
    searchAction: '检索',
    noHitsTitle: '没有命中相关内容',
    noHitsDesc: '换个问法，或先上传文档。',
    secHits: '命中片段',
    hitsTitle: '命中',
    hitsDesc: '共 {n} 条片段，按相似度从高到低',
    hitsDescOne: '共 {n} 条片段，按相似度从高到低',
    expandFull: '展开全文',

    timeUnknown: '未知时间',
    monthsAgo: '{n} 个月前',
  },
  en: {
    embeddingBusy: 'Embedding…',
    title: 'Runbooks',
    embedNotConfigured: 'Runbooks are off — ask an administrator to enable the embedding model on the server',
    upload: 'Upload',
    uploadDialogTitle: 'Upload a document',
    tabDocs: 'Library',
    tabSearch: 'Search test',

    syncTitle: 'Sync Splunk objects',
    syncDesc: 'Generated SPL uses synced objects instead of guessing field names. Re-syncing only updates what changed.',
    syncKind_savedsearches: 'Saved searches',
    syncKind_lookups: 'Lookups (fields + samples)',
    syncKind_macros: 'Macros',
    syncKind_datamodels: 'Data models',
    syncKind_dashboards: 'Dashboard panel searches',
    syncKind_eventtypes: 'Eventtypes',
    syncNow: 'Sync now',
    syncRunning: 'Syncing…',
    syncClear: 'Clear synced objects',
    syncConfirmClear: 'Delete every knowledge-base entry that came from Splunk objects? Manually uploaded documents are untouched.',
    syncOkCleared: 'Synced objects cleared',
    syncErrClear: 'Clear failed; the synced objects are still there',
    syncResult: 'Added {added} · updated {updated} · unchanged {unchanged} · removed {removed} ({ms} ms)',
    syncLastNever: 'Never synced',
    syncLast: 'Last sync {when}',
    syncScheduledOn: 'Scheduled: every {h} h (copilot.conf [kb_sync])',
    syncScheduledOff: 'Scheduled sync is off (copilot.conf [kb_sync] enabled=1)',
    syncNoKinds: 'Pick at least one object kind',
    sourceObject: 'Splunk object',
    sourceCorrection: 'Chat correction',
    filterCorrections: 'Corrections',
    tabSolutions: 'Solutions',
    solDesc: 'Questions whose SPL returned rows on this instance; similar questions reuse them automatically',
    solCount: '{n} total · {enabled} enabled',
    solEmptyTitle: 'No verified solutions yet',
    solEmptyDesc: 'Ask on the home page; once a query returns rows it shows up here.',
    solColQuestion: 'Question',
    solColHits: 'Rows',
    solColUses: 'Reused',
    solColLastUsed: 'Last reused',
    solColEnabled: 'Enabled',
    solNever: 'Never',
    solTryHome: 'Run on the home page',
    solConfirmDelete: 'Delete the solution for "{q}"?',
    solConfirmDeleteBody: "This can't be undone, and the question stops being used as an example.",
    filterSource: 'Source',
    filterAll: 'All',
    filterManual: 'Uploaded',
    filterObjects: 'Splunk objects',

    confirmDelete: 'Delete "{name}"? This removes {n} chunks and cannot be undone.',
    confirmDeleteOne: 'Delete "{name}"? This removes 1 chunk and cannot be undone.',
    okDeleted: 'Deleted "{name}"',
    errDelete: 'Delete failed — reverted to the server state',
    untitled: '(untitled)',
    chunkCount: '{n} chunks',
    chunkCountOne: '1 chunk',
    deleteDoc: 'Delete {name}',

    secDocsOverview: 'Library overview',
    secDocsList: 'Documents',
    docsListTitle: 'Documents',
    kpiDocs: 'Documents',
    kpiChunks: 'Chunks',
    kpiNewestNoTs: 'No timestamp',
    kpiNewest: 'Last indexed',

    emptyTitle: 'No runbooks yet',
    emptyDesc: 'Upload the first document and the AI will cite it during analysis.',
    uploadFirst: 'Upload the first one',

    errTitleBodyRequired: 'Both title and body are required',
    fieldTitle: 'Title',
    titlePlaceholder: 'For example: Ransomware response runbook v3',
    fieldBody: 'Body',
    bodyPlaceholder: 'Paste Markdown or plain text — 5–20k characters works well.',
    chunkEstimate: 'about {chunks} chunks · {chars} characters',
    advanced: 'Advanced',
    fieldMetadata: 'Metadata',
    metaKeyPlaceholder: 'key (e.g. source)',
    metaValuePlaceholder: 'value (e.g. internal-wiki)',
    metaKeyAria: 'Metadata {i} key',
    metaValueAria: 'Metadata {i} value',
    metaRemove: 'Remove',
    metaRemoveAria: 'Remove metadata {i}',
    addField: 'Add a pair',
    uploadedChunks: 'Uploaded · {n} chunks · going to the library…',
    uploadedChunksOne: 'Uploaded · 1 chunk · going to the library…',
    submitEmbedding: 'Submit and embed',

    similarity: 'Score {score}',
    secSearchForm: 'Search',
    searchPlaceholder: 'Ask a question and see which passages it hits…',
    searchAria: 'Search query',
    clear: 'Clear',
    topKAria: 'Number of results',
    topK: 'Top {n}',
    searching: 'Searching',
    searchAction: 'Search',
    noHitsTitle: 'Nothing matched',
    noHitsDesc: 'Try asking differently, or upload a document first.',
    secHits: 'Matching passages',
    hitsTitle: 'Matches',
    hitsDesc: '{n} passages, highest score first',
    hitsDescOne: '1 passage',
    expandFull: 'Show the full passage',

    timeUnknown: 'Unknown time',
    monthsAgo: '{n} mo ago',
  },
} satisfies Bundle<KbKey>
