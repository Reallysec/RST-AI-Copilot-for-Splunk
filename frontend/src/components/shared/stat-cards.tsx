// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { ReactNode } from 'react'

import { HintTip } from '@/components/hint-tip'
import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { cn } from '@/lib/utils'

/*
 * 全站的 KPI 指标卡：每个数字一张 `Frame dense`，卡头是名称和一枚灰度图标，
 * 卡身是数字，下面一条细线隔开最多两行说明。
 *
 * 几处是量过的：卡之间 gap-6（比区块间距大一档）；名称用 foreground/70，比正式卡片
 * 标题弱一档又不至于和说明同级；卡头必须能换行，否则窄屏下名称会被挤成好几行。
 */
export type StatCard = {
  /** 数字下面的第一行：名称没说清这一格数的是什么时才用。 */
  label?: string
  title: string
  value: string
  /** 数字下面的第二行。 */
  hint?: string
  /** 怎么算出来的这类细节，放进名称旁的问号。 */
  tip?: string
  /** 没有天然图标的指标（覆盖率、计数）不必硬配一个。 */
  icon?: ReactNode
  /** 需要先看这一格时给图标上色；只染图标，不铺底色。 */
  tone?: 'destructive' | 'warning'
}

const ICON_COLOR = {
  destructive: 'text-destructive',
  warning: 'text-warning',
  none: 'text-muted-foreground',
} as const

/* 列数跟着卡数走：三张不该排成 2 + 1，落单的那张像是少加载了一格。 */
const GRID_COLS = [
  '',
  '',
  '@2xl:grid-cols-2',
  '@md:grid-cols-2 @xl:grid-cols-3',
  '@2xl:grid-cols-2 @4xl:grid-cols-4',
]

function Stat({ card }: { card: StatCard }) {
  const captions = [card.label, card.hint].filter(Boolean)
  return (
    <Frame dense className="h-full min-w-0">
      <FrameHeader className="flex-row flex-wrap items-center justify-between gap-3 pb-[calc(var(--frame-panel-header-py)+2px)]">
        <FrameTitle className="flex items-center gap-1 text-sm font-medium text-foreground/70">
          {card.title}
          {card.tip && <HintTip text={card.tip} />}
        </FrameTitle>
        {card.icon && (
          <span className={cn('flex [&_svg]:size-4', ICON_COLOR[card.tone ?? 'none'])}>{card.icon}</span>
        )}
      </FrameHeader>
      <FramePanel className="flex flex-1 flex-col gap-2.5">
        <span className="text-2xl font-medium tracking-tight text-foreground tabular-nums">{card.value}</span>
        {captions.length > 0 && (
          <div className="space-y-1 border-t pt-2.5 text-xs text-muted-foreground">
            {captions.map((c, i) => (
              <div key={i}>{c}</div>
            ))}
          </div>
        )}
      </FramePanel>
    </Frame>
  )
}

export function StatCards({ cards, className }: { cards: StatCard[]; className?: string }) {
  return (
    // 列数按这一排自己的宽度算，因为它也会被放进比整页窄的一栏里。
    <div
      className={cn(
        '@container grid w-full auto-rows-fr items-stretch gap-6',
        GRID_COLS[Math.min(cards.length, 4)],
        className,
      )}
    >
      {cards.map((c) => (
        <Stat key={c.title} card={c} />
      ))}
    </div>
  )
}
