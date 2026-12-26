// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { NAV_TABS, type NavGroup, type NavItem } from './data'

function onPage(pathname: string, item: NavItem) {
  return item.exact
    ? pathname === item.href
    : pathname === item.href || pathname.startsWith(`${item.href}/`)
}

/**
 * 路径落在这一项上就算选中（"/" 要完全相同，其余按前缀）；这一项带头的那组标签页里
 * 任何一页也算（在 /license 时「设置」亮着），因为标签页本身不在侧栏里。
 */
export function isNavActive(pathname: string, item: NavItem, tabs: NavGroup[] = NAV_TABS) {
  if (onPage(pathname, item)) return true
  const family = tabs.find((g) => g.items[0]?.href === item.href)
  return family?.items.some((m) => onPage(pathname, m)) ?? false
}
