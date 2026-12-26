// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useSidebar } from '@/components/ui/sidebar'
import { useT } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { shellCopy } from '@/locales/shell'

/*
 * 骑在侧栏边线上的收起 / 展开把手：平时是两小段竖线（和分隔线同色，不像把线戳断），
 * 悬停时两段各转 40° 折成一个箭头，指向点下去会去的方向，旁边浮出一个小标签。
 *
 * 垂直位置从顶栏下沿起算居中，不按整个视口，否则会压到顶栏上。
 * 只在桌面出现：md 以下侧栏是抽屉，由顶栏左边的按钮打开。
 */

/* 上段绕下端转、下段绕上端转；收起时箭头朝右，展开时朝左。 */
const TILT = {
  expanded: ['group-hover/rail:rotate-40', 'group-hover/rail:-rotate-40'],
  collapsed: ['group-hover/rail:-rotate-40', 'group-hover/rail:rotate-40'],
} as const

const SEGMENT = 'block h-2 w-0.5 bg-border transition-all duration-100 ease-linear group-hover/rail:bg-foreground/50'

export function SidebarRailToggle() {
  const t = useT(shellCopy)
  const { state, toggleSidebar } = useSidebar()
  const open = state === 'expanded'
  const [upper, lower] = TILT[state]

  return (
    <button
      type="button"
      onClick={toggleSidebar}
      aria-label={t(open ? 'collapseNav' : 'expandNav')}
      className={cn(
        'group/rail fixed z-30 hidden h-12 w-7 cursor-pointer items-center pl-2 outline-none md:flex',
        'top-[calc(var(--header-height)+50%)] -translate-y-1/2 transition-[left] duration-200 ease-linear',
        'focus-visible:rounded-sm focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1',
        open ? 'left-(--sidebar-width)' : 'left-(--sidebar-width-icon)',
      )}
    >
      <span aria-hidden="true" className="flex flex-col items-center">
        <span className={cn(SEGMENT, 'origin-bottom rounded-t-full', upper)} />
        <span className={cn(SEGMENT, 'origin-top rounded-b-full', lower)} />
      </span>
      <span
        className={cn(
          'pointer-events-none absolute left-full -ml-2 -translate-x-0.5 opacity-0 transition-all duration-200 ease-out',
          'group-hover/rail:translate-x-0 group-hover/rail:opacity-100',
          'rounded-md border border-border bg-foreground px-2 py-0.5 text-11 font-medium whitespace-nowrap text-background shadow-xs shadow-black/5',
        )}
      >
        {t(open ? 'collapse' : 'expand')}
      </span>
    </button>
  )
}
