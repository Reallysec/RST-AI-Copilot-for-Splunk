// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 数据接入助手页（三步向导：样本 → 配置 → 试跑 / 写入）。样板见 `shell.ts` 开头。 */
export type OnboardKey =
  | 'title'
  | 'step1'
  | 'step2'
  | 'step3'
  | 'srcPaste'
  | 'srcSourcetype'
  | 'samplePlaceholder'
  | 'sampleHint'
  | 'indexPlaceholder'
  | 'targetSourcetype'
  | 'targetSourcetypeHint'
  | 'analyze'
  | 'analyzing'
  | 'generate'
  | 'generating'
  | 'dryrun'
  | 'dryrunning'
  | 'apply'
  | 'applying'
  | 'rollback'
  | 'download'
  | 'back'
  | 'next'
  | 'restart'
  | 'analysisTitle'
  | 'fmtJson'
  | 'fmtKv'
  | 'fmtCsv'
  | 'fmtSyslog'
  | 'fmtMultiline'
  | 'fmtText'
  | 'fmtEmpty'
  | 'fmtUnknown'
  | 'kpiFormat'
  | 'kpiLines'
  | 'kpiTimestamp'
  | 'kpiTimestampNone'
  | 'kpiFields'
  | 'fieldCandidates'
  | 'sampleSourceSourcetype'
  | 'sampleSourcePaste'
  | 'specTitle'
  | 'specNotes'
  | 'specConfidence'
  | 'propsConf'
  | 'transformsConf'
  | 'propsHint'
  | 'extractions'
  | 'evals'
  | 'cimMapping'
  | 'cimNone'
  | 'cimModel'
  | 'engineAgentic'
  | 'coverageTitle'
  | 'coverageSummary'
  | 'coverageEmpty'
  | 'colField'
  | 'colRatio'
  | 'colSample'
  | 'cimTitle'
  | 'cimOk'
  | 'cimMissing'
  | 'cimMissingOne'
  | 'cimMapped'
  | 'dryrunSpl'
  | 'applyTitle'
  | 'targetApp'
  | 'targetAppHint'
  | 'applyDone'
  | 'applyDoneNoReload'
  | 'applyBackup'
  | 'rollbackConfirm'
  | 'rollbackDone'
  | 'rollbackNothing'
  | 'rollbackRemoved'
  | 'verifySpl'
  | 'errAnalyze'
  | 'errGenerate'
  | 'errDryrun'
  | 'errApply'
  | 'errRollback'
  | 'needSourcetype'
  | 'needIndexForDryrun'
  | 'stepsLabel'
  | 'sampleLabel'
  | 'dryrunIndexLabel'
  | 'rollbackTitle'

export const onboardCopy = {
  zh: {
    title: '数据接入',
    step1: '样本',
    step2: '配置',
    step3: '试跑与写入',

    srcPaste: '粘贴日志',
    srcSourcetype: '从已有 sourcetype 采样',
    samplePlaceholder: '粘贴 10–200 行原始日志（一行一条事件；多行事件原样粘）…',
    sampleHint: '样本只用来判断格式与写正则，按当前脱敏档位处理后才发给模型。',
    indexPlaceholder: '选择 index / sourcetype',
    targetSourcetype: '目标 sourcetype',
    targetSourcetypeHint: '生成的 props 写在这个 stanza 下；已有 sourcetype 采样时自动带入。',
    analyze: '分析样本',
    analyzing: '分析中…',
    generate: '生成配置',
    generating: '生成中（会调用模型）…',
    dryrun: '在真数据上试跑',
    dryrunning: '试跑中…',
    apply: '写入 local/props.conf',
    applying: '写入中…',
    rollback: '回滚到上一版',
    download: '下载 props.conf',
    back: '上一步',
    next: '下一步',
    restart: '换一份样本',

    analysisTitle: '样本识别',
    fmtJson: 'JSON',
    fmtKv: 'key=value',
    fmtCsv: 'CSV / 分隔符',
    fmtSyslog: 'syslog',
    fmtMultiline: '多行事件',
    fmtText: '自由文本',
    fmtEmpty: '空',
    fmtUnknown: '未知',
    kpiFormat: '格式',
    kpiLines: '样本行数',
    kpiTimestamp: '时间戳',
    kpiTimestampNone: '未识别',
    kpiFields: '字段候选',
    fieldCandidates: '字段候选',
    sampleSourceSourcetype: '来自 sourcetype 采样',
    sampleSourcePaste: '来自粘贴',

    specTitle: '生成的配置',
    specNotes: '模型说明',
    specConfidence: '置信度',
    propsConf: 'props.conf',
    transformsConf: 'transforms.conf',
    propsHint: '可以直接改；试跑和写入用的都是这里的文本。',
    extractions: '字段抽取（rex）',
    evals: '派生字段（eval）',
    cimMapping: 'CIM 映射',
    cimNone: '未映射到 CIM 数据模型',
    cimModel: '数据模型',
    engineAgentic: '模型已在 sourcetype 上自验过正则',

    coverageTitle: '抽取率',
    coverageSummary: '扫描 {total} 条事件 · {covered}/{count} 个字段抽取率 ≥ 90% · 平均 {overall}%',
    coverageEmpty: '没有扫到事件——检查 index / sourcetype 是否有近期数据。',
    colField: '字段',
    colRatio: '抽取率',
    colSample: '样例',
    cimTitle: 'CIM 校验',
    cimOk: '{model} 必填字段全部覆盖',
    cimMissing: '{model} 缺 {n} 个必填字段：{fields}',
    cimMissingOne: '{model} 缺 {n} 个必填字段：{fields}',
    cimMapped: '已映射',
    dryrunSpl: '试跑用的 SPL',

    applyTitle: '写入',
    targetApp: '目标 app',
    targetAppHint: '写到 $SPLUNK_HOME/etc/apps/<app>/local/props.conf；已有文件先备份成 .bak-<时间戳>。',
    applyDone: '已写入 {path}，配置已重载。',
    applyDoneNoReload: '已写入 {path}；重载失败，重启 splunkd 后生效。',
    applyBackup: '备份：{backup}',
    rollbackTitle: '回滚 {app} 的配置？',
    rollbackConfirm: '{app} 里刚写入的 props.conf（以及同次写入的 transforms.conf）会还原成写入前的版本，本次写入的内容会丢失。',
    rollbackDone: '已从 {backup} 还原。',
    rollbackNothing: '没有可还原的备份。',
    rollbackRemoved: '写入前没有 props.conf，已删除本次写入的 {path}。',
    verifySpl: '验证：`| tstats count where index={index} sourcetype={sourcetype} by {field}`',

    errAnalyze: '样本分析失败',
    errGenerate: '生成失败',
    errDryrun: '试跑失败',
    errApply: '写入失败',
    errRollback: '回滚失败',
    needSourcetype: '先填目标 sourcetype',
    needIndexForDryrun: '试跑需要选 index / sourcetype（真数据在哪）',
    stepsLabel: '步骤',
    sampleLabel: '日志样本',
    dryrunIndexLabel: '试跑数据（index / sourcetype）',
  },
  en: {
    title: 'Data onboarding',
    step1: 'Sample',
    step2: 'Config',
    step3: 'Dry-run & apply',

    srcPaste: 'Paste logs',
    srcSourcetype: 'Sample an existing sourcetype',
    samplePlaceholder: 'Paste 10–200 raw log lines (one event per line; multi-line events as-is)…',
    sampleHint: 'The sample is only used to detect the format and write regexes; it is masked per the current masking level before reaching the model.',
    indexPlaceholder: 'Pick index / sourcetype',
    targetSourcetype: 'Target sourcetype',
    targetSourcetypeHint: 'The generated props go under this stanza; filled in automatically when sampling an existing sourcetype.',
    analyze: 'Analyze sample',
    analyzing: 'Analyzing…',
    generate: 'Generate config',
    generating: 'Generating (calls the model)…',
    dryrun: 'Dry-run on real data',
    dryrunning: 'Running…',
    apply: 'Write local/props.conf',
    applying: 'Writing…',
    rollback: 'Roll back',
    download: 'Download props.conf',
    back: 'Back',
    next: 'Next',
    restart: 'Start over',

    analysisTitle: 'Sample detection',
    fmtJson: 'JSON',
    fmtKv: 'key=value',
    fmtCsv: 'CSV / delimited',
    fmtSyslog: 'syslog',
    fmtMultiline: 'Multi-line events',
    fmtText: 'Free text',
    fmtEmpty: 'Empty',
    fmtUnknown: 'Unknown',
    kpiFormat: 'Format',
    kpiLines: 'Sample lines',
    kpiTimestamp: 'Timestamp',
    kpiTimestampNone: 'Not detected',
    kpiFields: 'Field candidates',
    fieldCandidates: 'Field candidates',
    sampleSourceSourcetype: 'sampled from the sourcetype',
    sampleSourcePaste: 'pasted',

    specTitle: 'Generated config',
    specNotes: 'Model notes',
    specConfidence: 'Confidence',
    propsConf: 'props.conf',
    transformsConf: 'transforms.conf',
    propsHint: 'Editable; the dry-run and the write both use this text.',
    extractions: 'Field extractions (rex)',
    evals: 'Derived fields (eval)',
    cimMapping: 'CIM mapping',
    cimNone: 'Not mapped to a CIM data model',
    cimModel: 'Data model',
    engineAgentic: 'The model verified the regexes on the sourcetype',

    coverageTitle: 'Extraction coverage',
    coverageSummary: '{total} events scanned · {covered}/{count} fields ≥ 90% · average {overall}%',
    coverageEmpty: 'No events scanned — check that the index / sourcetype has recent data.',
    colField: 'Field',
    colRatio: 'Coverage',
    colSample: 'Sample',
    cimTitle: 'CIM check',
    cimOk: 'All required {model} fields covered',
    cimMissing: '{model}: {n} required fields missing: {fields}',
    cimMissingOne: '{model}: 1 required field missing: {fields}',
    cimMapped: 'Mapped',
    dryrunSpl: 'Dry-run SPL',

    applyTitle: 'Apply',
    targetApp: 'Target app',
    targetAppHint: 'Written to $SPLUNK_HOME/etc/apps/<app>/local/props.conf; an existing file is backed up as .bak-<timestamp> first.',
    applyDone: 'Written to {path}; config reloaded.',
    applyDoneNoReload: 'Written to {path}; reload failed — takes effect after a splunkd restart.',
    applyBackup: 'Backup: {backup}',
    rollbackTitle: 'Roll back the config in {app}?',
    rollbackConfirm: 'props.conf in {app} (and transforms.conf, if the last apply wrote it) goes back to the version before that apply. What this apply wrote is lost.',
    rollbackDone: 'Restored from {backup}.',
    rollbackNothing: 'No backup to restore.',
    rollbackRemoved: 'There was no props.conf before; removed the file this session wrote ({path}).',
    verifySpl: 'Verify: `| tstats count where index={index} sourcetype={sourcetype} by {field}`',

    errAnalyze: 'Sample analysis failed',
    errGenerate: 'Generation failed',
    errDryrun: 'Dry-run failed',
    errApply: 'Write failed',
    errRollback: 'Rollback failed',
    needSourcetype: 'Fill in the target sourcetype first',
    needIndexForDryrun: 'The dry-run needs an index / sourcetype (where the real data is)',
    stepsLabel: 'Steps',
    sampleLabel: 'Log sample',
    dryrunIndexLabel: 'Dry-run data (index / sourcetype)',
  },
} satisfies Bundle<OnboardKey>
