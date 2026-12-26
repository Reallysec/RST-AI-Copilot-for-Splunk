// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { Sidebar, SidebarContent, SidebarFooter, SidebarHeader } from '@/components/ui/sidebar'

import { NavHelp } from './nav-help'
import { NavMenu } from './nav-menu'
import { NavSearch } from './nav-search'

/*
 * 左侧栏。顶栏横贯全宽，所以侧栏从顶栏下沿开始，高度扣掉顶栏；底色和内容区一样，
 * 两列之间只靠一条竖线分开。标志和产品名在顶栏里，侧栏不再重复。
 *
 *   顶部  搜索入口 + 查询历史
 *   中间  业务分组 + 管理
 *   底部  文档和其他产品（打开官网）
 */
const BELOW_HEADER = 'top-(--header-height) h-[calc(100svh-var(--header-height))]!'

export function AppSidebar() {
  return (
    <Sidebar collapsible="icon" className={BELOW_HEADER}>
      <SidebarHeader className="px-2 pt-4 in-data-[state=collapsed]:items-start">
        <NavSearch />
      </SidebarHeader>
      <SidebarContent className="gap-2 px-2">
        <NavMenu />
      </SidebarContent>
      <SidebarFooter className="px-2 pb-2">
        <NavHelp />
      </SidebarFooter>
    </Sidebar>
  )
}
