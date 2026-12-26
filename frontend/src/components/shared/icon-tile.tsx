// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { ReactNode } from 'react'

import { cn } from '@/lib/utils'

/*
 * 指标前面那块灰底小方砖：图标居中，浅色下一圈底色描边加一点投影，深色下改成细边。
 * sm 用在密的列表里，md 是指标卡，lg 是走势卡里的小指标。
 */
const SIZE = {
  sm: 'size-8 [&_svg]:size-3.5',
  md: 'size-9 [&_svg]:size-4',
  lg: 'size-10.5 [&_svg]:size-4',
} as const

export function IconTile({ icon, size = 'md' }: { icon: ReactNode; size?: keyof typeof SIZE }) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        'inline-flex shrink-0 items-center justify-center rounded-lg bg-muted text-sm',
        'border-2 border-background shadow-[0_1px_3px_0_rgba(0,0,0,0.14)] dark:border',
        '[&_svg]:pointer-events-none [&_svg]:text-accent-foreground',
        SIZE[size],
      )}
    >
      {icon}
    </span>
  )
}
