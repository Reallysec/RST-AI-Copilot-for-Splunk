// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 分析记录页。样板见 `shell.ts` 开头。 */
export type AnalysisKey =
  | 'title'
  | 'kindAll'
  | 'kindInvestigation'
  | 'kindTriage'
  | 'kindResultExplain'
  | 'kindIncident'
  | 'secIndicators'
  | 'secNextSteps'
  | 'secFilter'
  | 'searchPlaceholder'
  | 'searchAria'
  | 'countMatched'
  | 'countTotal'
  | 'countTotalOne'
  | 'emptyFilteredTitle'
  | 'emptyFilteredDesc'
  | 'emptyTitle'
  | 'emptyDesc'
  | 'secList'
  | 'loadMore'
  | 'detailTriage'
  | 'triageTitle'
  | 'triageTitleOne'
  | 'detailInvestigation'
  | 'detailFallbackTitle'
  | 'askAboutSubject'
  | 'openInTriage'

export const analysisCopy = {
  zh: {
    title: '分析记录',
    kindAll: '全部',
    kindInvestigation: '调查',
    kindTriage: '分诊',
    kindResultExplain: '结果解读',
    kindIncident: '事件报告',
    secIndicators: '指标',
    secNextSteps: '下一步',
    secFilter: '筛选与搜索',
    searchPlaceholder: '搜索标题与摘要…',
    searchAria: '搜索分析记录',
    countMatched: '匹配 {n} 条',
    countTotal: '共 {n} 条分析记录',
    countTotalOne: '共 {n} 条分析记录',
    emptyFilteredTitle: '没有匹配的记录',
    emptyFilteredDesc: '换个关键词，或把分类切回「全部」。',
    emptyTitle: '暂无分析记录',
    emptyDesc: '跑一次告警调查、批量分诊或结果解读后出现。',
    secList: '记录列表',
    loadMore: '加载更多（还有 {n} 条）',
    detailTriage: '告警分诊',
    triageTitle: '分诊 {n} 个聚类',
    triageTitleOne: '分诊 1 个聚类',
    detailInvestigation: '告警调查',
    detailFallbackTitle: '分析记录',
    askAboutSubject: '查这个主体',
    openInTriage: '在批量分诊中打开',
  },
  en: {
    title: 'Investigations',
    kindAll: 'All',
    kindInvestigation: 'Investigation',
    kindTriage: 'Triage',
    kindResultExplain: 'Result readout',
    kindIncident: 'Incident report',
    secIndicators: 'Indicators',
    secNextSteps: 'Next steps',
    secFilter: 'Filter and search',
    searchPlaceholder: 'Search titles and summaries…',
    searchAria: 'Search investigations',
    countMatched: '{n} matching',
    countTotal: '{n} records',
    countTotalOne: '1 record',
    emptyFilteredTitle: 'Nothing matches',
    emptyFilteredDesc: 'Try another term, or switch the category back to "All".',
    emptyTitle: 'No records yet',
    emptyDesc: 'One appears after you run an investigation, a triage or a result readout.',
    secList: 'Records',
    loadMore: 'Load more ({n} left)',
    detailTriage: 'Alert triage',
    triageTitle: 'Triage of {n} clusters',
    triageTitleOne: 'Triage of 1 cluster',
    detailInvestigation: 'Alert investigation',
    detailFallbackTitle: 'Record',
    askAboutSubject: 'Ask about this subject',
    openInTriage: 'Open in Triage',
  },
} satisfies Bundle<AnalysisKey>
