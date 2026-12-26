// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Bundle } from '@/lib/i18n'

/** 个人资料 / 偏好设置页 + 侧栏底部账号菜单。样板见 `shell.ts` 开头。 */
export type AccountKey =
  | 'tabPreferences'
  | 'menuOpen'
  | 'themeSystem'
  | 'fieldAccount'
  | 'cardUi'
  | 'fieldLanguage'
  | 'fieldLanguageDesc'
  | 'fieldTheme'
  | 'cardQuery'
  | 'fieldDefaultIndex'
  | 'fieldDefaultIndexDesc'
  | 'fieldPageSize'
  | 'fieldColumns'
  | 'fieldColumnsDesc'
  | 'columnsCount'
  | 'columnsCountOne'
  | 'columnsNone'
  | 'columnsReset'
  | 'columnsResetOk'
  | 'savedHint'

export const accountCopy = {
  zh: {
    tabPreferences: '偏好设置',
    menuOpen: '打开账号菜单',
    themeSystem: '跟随系统',

    fieldAccount: '账号',

    cardUi: '界面',
    fieldLanguage: '语言',
    fieldLanguageDesc: '界面文案的语言；后端返回的分析内容不受影响。',
    fieldTheme: '主题',

    cardQuery: '查询',
    fieldDefaultIndex: '默认索引',
    fieldDefaultIndexDesc: '每次进智能查询时预选的索引；「自动」由路由按问题挑。',
    fieldPageSize: '每页行数',
    fieldColumns: '记住的列集',
    fieldColumnsDesc: '结果表里你为各索引挑过的列，按索引记着。',
    columnsCount: '{n} 个索引',
    columnsCountOne: '{n} 个索引',
    columnsNone: '还没有',
    columnsReset: '全部重置',
    columnsResetOk: '列集已重置',
    savedHint: '改动即时保存。',
  },
  en: {
    tabPreferences: 'Preferences',
    menuOpen: 'Open account menu',
    themeSystem: 'System',

    fieldAccount: 'Account',

    cardUi: 'Interface',
    fieldLanguage: 'Language',
    fieldLanguageDesc: 'Language of the interface; analysis content from the backend is unaffected.',
    fieldTheme: 'Theme',

    cardQuery: 'Query',
    fieldDefaultIndex: 'Default index',
    fieldDefaultIndexDesc: 'Preselected when you open Ask; "auto" lets the router pick per question.',
    fieldPageSize: 'Rows per page',
    fieldColumns: 'Remembered columns',
    fieldColumnsDesc: 'The columns you picked in result tables, kept per index.',
    columnsCount: '{n} indices',
    columnsCountOne: '1 index',
    columnsNone: 'None yet',
    columnsReset: 'Reset all',
    columnsResetOk: 'Column sets reset',
    savedHint: 'Changes are saved immediately.',
  },
} satisfies Bundle<AccountKey>
