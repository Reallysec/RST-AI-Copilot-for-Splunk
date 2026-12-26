// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/*
 * 外壳文案：侧栏分组名、导航项、账号菜单、顶栏、试用额度表、个人资料抽屉。
 *
 * 这一份是全站 i18n 的样板，其它页照它写：
 *   1. 一个页/一块一个文件，导出 `xxxCopy`，形状是 { zh: {...}, en: {...} }；
 *   2. 键用「说这句话在干什么」命名（navAlerts、logout），不要用中文原文当键 ——
 *      文案一改键就失效；
 *   3. en 缺键会回落到 zh，界面上不会出现裸键，所以可以分批补；
 *   4. 带变量的写 `{n}` 占位，调用处 t('matched', { n }).
 *
 * 导航项的英文**不是直译**。中文那栏是四字词，直译过去长度从 3 到 18 个字符不等，
 * 排在一条 260px 的轨道上像一把没剪齐的刘海；而且直译出来的词（"Security posture"
 * / "Bulk triage" / "Call audit"）在英文安全产品里不是这么叫的。取的是同类产品里
 * 那个位置惯用的名字，一律收到一到两个词。
 */

export type ShellKey =
  | 'groupOps'
  | 'groupReference'
  | 'groupAdmin'
  | 'navPosture'
  | 'navChat'
  | 'navAnalysis'
  | 'navTriage'
  | 'navRules'
  | 'navFields'
  | 'navKb'
  | 'navBaseline'
  | 'navAssets'
  | 'navOnboard'
  | 'navPlatform'
  | 'navSettings'
  | 'navAlerts'
  | 'navReports'
  | 'navUsers'
  | 'navAi'
  | 'navLicense'
  | 'navAudit'
  | 'navNotify'
  // 顶栏 / 导航栏控件
  | 'menu'
  | 'collapseNav'
  | 'expandNav'
  | 'collapse'
  | 'expand'
  | 'searchPlaceholder'
  | 'queryHistory'
  | 'inPageNav'
  | 'notSynced'
  | 'syncScope'
  // 横幅
  | 'goActivate'
  // 主题三档
  | 'themeLight'
  | 'themeDark'
  // 角色
  | 'roleAdmin'
  | 'roleAnalyst'
  | 'roleViewer'
  | 'langSwitchTo'
  | 'themeSwitchTo'
  | 'otherProducts'
  | 'documentation'
  | 'sourceCode'
  | 'roleHintAdmin'
  | 'roleHintAnalyst'
  | 'roleHintViewer'
  // 试用额度
  | 'navLocked'
  // 个人资料
  | 'notSignedIn'

export const shellCopy = {
  zh: {
    groupOps: '安全运营',
    groupReference: '基础数据',
    groupAdmin: '管理',
    navPosture: '安全态势',
    navChat: '智能查询',
    navAnalysis: '分析记录',
    navTriage: '批量分诊',
    navRules: '检测规则',
    navFields: '字段字典',
    navKb: '处置手册',
    navBaseline: '基线巡检',
    navAssets: '资产台账',
    navOnboard: '数据接入',
    navPlatform: '平台健康',
    navSettings: '系统设置',
    navAlerts: '实时告警',
    navReports: '运营报告',
    navUsers: '用户',
    navAi: 'AI 配置',
    navLicense: '产品激活',
    navAudit: '调用审计',
    navNotify: '对外通道',

    menu: '菜单',
    collapseNav: '收起导航栏',
    expandNav: '展开导航栏',
    collapse: '收起',
    expand: '展开',
    searchPlaceholder: '搜索…',
    queryHistory: '查询历史',
    inPageNav: '页面内导航',
    notSynced: '未同步',
    syncScope: '部分历史 / 偏好 / 快捷查询 / 分诊状态',

    goActivate: '去激活',

    themeLight: '浅色',
    themeDark: '深色',

    roleAdmin: '管理员',
    roleAnalyst: '分析员',
    roleViewer: '只读',
    langSwitchTo: '切换到{lang}',
    themeSwitchTo: '切换到{theme}',
    otherProducts: '其他产品',
    documentation: '文档',
    sourceCode: '源代码（AGPL-3.0）',
    roleHintAdmin: '可以改配置、管账号',
    roleHintAnalyst: '可以查、可以处置，改不了网关配置',
    roleHintViewer: '只读：可以查询、检索、看解读，改不了任何东西',

    navLocked: '需要升级许可',

    notSignedIn: '未登录',
  },
  en: {
    groupOps: 'Operations',
    groupReference: 'Reference',
    groupAdmin: 'Admin',
    navPosture: 'Security posture',
    navChat: 'Ask AI',
    navAnalysis: 'Investigations',
    navTriage: 'Triage',
    navRules: 'Detection rules',
    navFields: 'Field dictionary',
    navKb: 'Runbooks',
    navBaseline: 'Baseline checks',
    navAssets: 'Asset inventory',
    navOnboard: 'Data onboarding',
    navPlatform: 'Platform health',
    navSettings: 'Settings',
    navAlerts: 'Alerts',
    navReports: 'Reports',
    navUsers: 'Users',
    navAi: 'AI settings',
    navLicense: 'License',
    navAudit: 'Audit log',
    navNotify: 'Outbound channels',

    menu: 'Menu',
    collapseNav: 'Collapse sidebar',
    expandNav: 'Expand sidebar',
    collapse: 'Collapse',
    expand: 'Expand',
    searchPlaceholder: 'Search…',
    queryHistory: 'Query history',
    inPageNav: 'Section navigation',
    notSynced: 'Not synced',
    syncScope: 'some history / preferences / saved queries / triage state',

    goActivate: 'Activate',

    themeLight: 'Light',
    themeDark: 'Dark',

    roleAdmin: 'Administrator',
    roleAnalyst: 'Analyst',
    roleViewer: 'Read-only',
    langSwitchTo: 'Switch to {lang}',
    themeSwitchTo: 'Switch to {theme}',
    otherProducts: 'Other products',
    documentation: 'Documentation',
    sourceCode: 'Source code (AGPL-3.0)',
    roleHintAdmin: 'Can change configuration and manage accounts',
    roleHintAnalyst: 'Can query and act on findings, but not change gateway configuration',
    roleHintViewer: 'Read-only: can query, search and read explanations, but change nothing',

    navLocked: 'Requires a license upgrade',

    notSignedIn: 'Not signed in',
  },
} satisfies Bundle<ShellKey>

/** 后端返回的角色名 → 文案键。角色是闭集，映射写死在这里比在四个组件里各写一份好。 */
export const ROLE_KEY: Record<string, ShellKey> = {
  admin: 'roleAdmin',
  analyst: 'roleAnalyst',
  viewer: 'roleViewer',
}

export const ROLE_HINT_KEY: Record<string, ShellKey> = {
  admin: 'roleHintAdmin',
  analyst: 'roleHintAnalyst',
  viewer: 'roleHintViewer',
}
