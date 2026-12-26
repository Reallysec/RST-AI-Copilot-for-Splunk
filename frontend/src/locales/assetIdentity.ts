// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 资产台账页。样板见 `shell.ts` 开头。 */
export type AssetIdentityKey =
  | 'title'
  | 'tabAssets'
  | 'tabIdentities'
  | 'secCoverage'
  | 'kpiCoverage'
  | 'coverageUnknown'
  | 'coverageDetail'
  | 'coverageNoSubject'
  | 'kpiAssets'
  | 'kpiIdentities'
  | 'secFilter'
  | 'searchPlaceholder'
  | 'searchAria'
  | 'countMatched'
  | 'countTotal'
  | 'countTotalOne'
  | 'errLoad'
  | 'secList'
  | 'emptyFilteredTitle'
  | 'emptyFilteredDesc'
  | 'emptyTitle'
  | 'emptyDesc'
  | 'colName'
  | 'colHostIp'
  | 'colAccount'
  | 'colCriticality'
  | 'colCategory'
  | 'colOwner'
  | 'colDepartment'
  | 'loadMore'
  | 'secImport'
  // CSV 导入卡
  | 'csvTitle'
  | 'csvDesc'
  | 'csvSources'
  | 'csvAvailable'
  | 'csvUnavailable'
  | 'csvAssetsLabel'
  | 'csvIdentitiesLabel'
  | 'csvColumns'
  | 'csvDownloadSample'
  | 'csvUpload'
  | 'csvImported'
  | 'csvImportedOne'
  | 'csvErrImport'
  | 'csvSampleAssets'
  | 'csvSampleIdentities'

export const assetIdentityCopy = {
  zh: {
    title: '资产台账',
    tabAssets: '资产',
    tabIdentities: '身份',
    secCoverage: '匹配情况',
    kpiCoverage: '覆盖率',
    coverageUnknown: '说不上',
    coverageDetail: '抽样 {sampled} 条告警，其中 {withSubject} 条有主体，命中 {matched} 条',
    coverageNoSubject: '抽样里没有带主体的告警',
    kpiAssets: '资产',
    kpiIdentities: '身份',
    secFilter: '台账筛选',
    searchPlaceholder: '名称、主机、IP、账号…',
    searchAria: '搜索资产台账',
    countMatched: '匹配 {n} 条',
    countTotal: '共 {n} 条',
    countTotalOne: '共 {n} 条',
    errLoad: '读取失败',
    secList: '台账列表',
    emptyFilteredTitle: '没有匹配的行',
    emptyFilteredDesc: '换个关键词试试。',
    emptyTitle: '还没有导入',
    emptyDesc: '在下方下载模板，填好后上传。',
    colName: '名称',
    colHostIp: '主机 / IP',
    colAccount: '账号',
    colCriticality: '重要度',
    colCategory: '类别',
    colOwner: '责任人',
    colDepartment: '部门',
    loadMore: '加载更多（还有 {n} 条）',
    secImport: '导入',

    csvTitle: '资产/身份富化',
    csvDesc: '关联告警中的 host / user / IP 到真实业务资产。列名须在白名单内，仅索引字符串值。',
    csvSources: '探测到的源：',
    csvAvailable: '可用',
    csvUnavailable: '不可用',
    csvAssetsLabel: '资产表（KV copilot_assets）',
    csvIdentitiesLabel: '身份表（KV copilot_identities）',
    csvColumns: '列：{cols}',
    csvDownloadSample: '下载样本',
    csvUpload: '上传 CSV',
    csvImported: '已导入 {n} 行 → {index}',
    csvImportedOne: '已导入 {n} 行 → {index}',
    csvErrImport: '导入失败',
    /* 样本 CSV 的示例行也跟着语言走：客户是照着这两行改的，中文界面下给一串
       英文人名和部门，第一件事是先把它们换掉。表头不翻 —— 那是后端认的列名。 */
    csvSampleAssets:
      '财务DB-01,WIN-DB01.corp.local,203.0.113.5,high,db,张三,财务部\nWeb-07,web-07.corp.local,,medium,server,李四,运维部\n',
    csvSampleIdentities:
      '张三,CORP\\jsmith,high,,财务部经理,财务部\n李四,lisi@corp.local,medium,,运维工程师,运维部\n',
  },
  en: {
    title: 'Asset inventory',
    tabAssets: 'Assets',
    tabIdentities: 'Identities',
    secCoverage: 'Match rate',
    kpiCoverage: 'Coverage',
    coverageUnknown: 'Unknown',
    coverageDetail: '{sampled} alerts sampled, {withSubject} had a subject, {matched} matched',
    coverageNoSubject: 'No sampled alert carried a subject',
    kpiAssets: 'Assets',
    kpiIdentities: 'Identities',
    secFilter: 'Filter',
    searchPlaceholder: 'Name, host, IP, account…',
    searchAria: 'Search the asset register',
    countMatched: '{n} matching',
    countTotal: '{n} rows',
    countTotalOne: '1 row',
    errLoad: 'Could not load the register',
    secList: 'Register',
    emptyFilteredTitle: 'Nothing matches',
    emptyFilteredDesc: 'Try another term.',
    emptyTitle: 'Nothing imported yet',
    emptyDesc: 'Download the template below, fill it in, then upload it.',
    colName: 'Name',
    colHostIp: 'Host / IP',
    colAccount: 'Account',
    colCriticality: 'Criticality',
    colCategory: 'Category',
    colOwner: 'Owner',
    colDepartment: 'Department',
    loadMore: 'Load more ({n} left)',
    secImport: 'Import',

    csvTitle: 'Asset and identity enrichment',
    csvDesc:
      'Links the host / user / IP in an alert to a real business asset. Column names must be on the allowlist; only string values are indexed.',
    csvSources: 'Sources detected:',
    csvAvailable: 'available',
    csvUnavailable: 'unavailable',
    csvAssetsLabel: 'Asset table (KV copilot_assets)',
    csvIdentitiesLabel: 'Identity table (KV copilot_identities)',
    csvColumns: 'Columns: {cols}',
    csvDownloadSample: 'Download a template',
    csvUpload: 'Upload CSV',
    csvImported: 'Imported {n} rows → {index}',
    csvImportedOne: 'Imported 1 row → {index}',
    csvErrImport: 'Import failed',
    csvSampleAssets:
      'Finance-DB-01,WIN-DB01.corp.local,203.0.113.5,high,db,J. Smith,Finance\nWeb-07,web-07.corp.local,,medium,server,L. Wu,Operations\n',
    csvSampleIdentities:
      'J. Smith,CORP\\jsmith,high,,Finance manager,Finance\nL. Wu,lwu@corp.local,medium,,SRE,Operations\n',
  },
} satisfies Bundle<AssetIdentityKey>
