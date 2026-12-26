// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 字段字典页。样板见 `shell.ts` 开头。 */
export type FieldDictKey =
  | 'title'
  | 'indexPlaceholder'
  | 'scan'
  | 'scanning'
  | 'errScan'
  | 'copied'
  | 'errCopy'
  | 'stagedToQuery'
  | 'aggQuestion'
  | 'pickIndexTitle'
  | 'pickIndexDesc'
  | 'secOverview'
  | 'typeMix'
  | 'unitFields'
  | 'noUsableFields'
  | 'secTable'
  | 'gridEmpty'
  | 'cardTitle'
  | 'cardDesc'
  | 'filterByName'
  | 'clearFilter'
  | 'filterByType'
  | 'typeAll'
  | 'typeOther'
  | 'paginationInfo'
  | 'indexCount'
  | 'kpiDocs'
  | 'kpiScannedLabel'
  | 'kpiScannedLabelOne'
  | 'kpiScanned'
  | 'kpiTruncated'
  | 'kpiEmpty'
  | 'kpiTopNone'
  | 'kpiTop'
  | 'colField'
  | 'colCardinality'
  | 'colSamples'
  | 'copyFieldName'
  | 'insertIntoQuery'
  | 'copySample'

export const fieldDictCopy = {
  zh: {
    title: '字段字典',
    indexPlaceholder: '选择 index',
    scan: '扫描 sourcetype',
    scanning: '扫描中…',
    errScan: '扫描失败',
    copied: '已复制 {text}',
    errCopy: '复制失败',
    stagedToQuery: '已暂存到查询页',
    aggQuestion: 'sourcetype={sourcetype} 里按 {field} 聚合，取 top 10',
    pickIndexTitle: '先选 index 和 sourcetype',
    pickIndexDesc: '按近 24 小时采样。',
    secOverview: '扫描概览',
    typeMix: '字段类型分布',
    unitFields: '字段',
    noUsableFields: '这个 sourcetype 近 24 小时没有可提取的字段',
    secTable: '字段表',
    gridEmpty: '没有匹配的字段。换个字段名关键词，或把类型筛选放开。',
    cardTitle: '字段',
    cardDesc: '样本值按出现次数倒序，点一下复制成 `字段="值"`，可以直接贴进 SPL',
    filterByName: '按字段名过滤',
    clearFilter: '清空过滤',
    filterByType: '按类型筛选',
    typeAll: '类型：全部',
    typeOther: '其他',
    paginationInfo: '{from} - {to} / 共 {count} 个字段',
    indexCount: '{n} 个 index',
    kpiDocs: '事件数',
    kpiScannedLabel: '采样 {n} 条事件',
    kpiScannedLabelOne: '采样 {n} 条事件',
    kpiScanned: '扫到的字段',
    kpiTruncated: '采样到上限，只看了前一批',
    kpiEmpty: '空字段',
    kpiTopNone: '没有可估算基数的字段',
    kpiTop: '基数最高的字段',
    colField: '字段',
    colCardinality: '独立值数 (≈)',
    colSamples: '样本值',
    copyFieldName: '复制字段名',
    insertIntoQuery: '插入到查询',
    copySample: '点击复制 {text}',
  },
  en: {
    title: 'Field dictionary',
    indexPlaceholder: 'Pick an index',
    scan: 'Scan sourcetype',
    scanning: 'Scanning…',
    errScan: 'Scan failed',
    copied: 'Copied {text}',
    errCopy: 'Could not copy',
    stagedToQuery: 'Staged for the query page',
    aggQuestion: 'In sourcetype={sourcetype}, aggregate by {field}, top 10',
    pickIndexTitle: 'Pick an index and a sourcetype',
    pickIndexDesc: 'Sampled from the last 24 h.',
    secOverview: 'Scan overview',
    typeMix: 'Field types',
    unitFields: 'fields',
    noUsableFields: 'This sourcetype yielded no extractable fields in the last 24 hours',
    secTable: 'Fields',
    gridEmpty: 'No field matches. Try another name, or widen the type filter.',
    cardTitle: 'Fields',
    cardDesc: 'Sample values are ordered by frequency. Click one to copy it as `field="value"`, ready to paste into SPL.',
    filterByName: 'Filter by field name',
    clearFilter: 'Clear filter',
    filterByType: 'Filter by type',
    typeAll: 'Type: all',
    typeOther: 'other',
    paginationInfo: '{from} - {to} of {count} fields',
    indexCount: '{n} indexes',
    kpiDocs: 'Events',
    kpiScannedLabel: '{n} events sampled',
    kpiScannedLabelOne: '1 event sampled',
    kpiScanned: 'Fields scanned',
    kpiTruncated: 'Sample cap hit — first batch only',
    kpiEmpty: 'Empty fields',
    kpiTopNone: 'No field has an estimable cardinality',
    kpiTop: 'Highest cardinality',
    colField: 'Field',
    colCardinality: 'Distinct values (≈)',
    colSamples: 'Samples',
    copyFieldName: 'Copy field name',
    insertIntoQuery: 'Insert into a query',
    copySample: 'Click to copy {text}',
  },
} satisfies Bundle<FieldDictKey>
