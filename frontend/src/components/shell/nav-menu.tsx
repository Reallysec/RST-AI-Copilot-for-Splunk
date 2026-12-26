// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { Link, useLocation } from '@tanstack/react-router'

import {
  SidebarGroup,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from '@/components/ui/sidebar'
import { useT } from '@/lib/i18n'
import { shellCopy, type ShellKey } from '@/locales/shell'

import { NAV_GROUPS, NAV_SECONDARY, type NavItem } from './data'
import { isNavActive } from './nav-active'
import { NavLock } from './nav-lock'

/*
 * 侧栏导航：四个业务分组，再加一组「管理」（偶尔才去的页面）。所有分组同一种行高和图标，
 * 选中行的样式在 AppShell 的 SidebarProvider 上统一声明。
 */

function Section({ label, items }: { label?: ShellKey; items: NavItem[] }) {
  const t = useT(shellCopy)
  const { pathname } = useLocation()
  return (
    <SidebarGroup>
      {/* 收起成图标列时不显示分组名，否则只剩两个被裁掉的字。 */}
      {label ? <SidebarGroupLabel className="in-data-[state=collapsed]:hidden">{t(label)}</SidebarGroupLabel> : null}
      <SidebarMenu>
        {items.map((item) => {
          const name = t(item.label)
          return (
            <SidebarMenuItem key={item.id}>
              <SidebarMenuButton
                isActive={isNavActive(pathname, item)}
                tooltip={name}
                render={<Link to={item.href as never} />}
              >
                {item.icon}
                <span>{name}</span>
                <NavLock item={item} />
              </SidebarMenuButton>
            </SidebarMenuItem>
          )
        })}
      </SidebarMenu>
    </SidebarGroup>
  )
}

export function NavMenu() {
  return (
    <>
      {NAV_GROUPS.map((g) => (
        <Section key={g.id} label={g.label} items={g.items} />
      ))}
      <Section label="groupAdmin" items={NAV_SECONDARY} />
    </>
  )
}
