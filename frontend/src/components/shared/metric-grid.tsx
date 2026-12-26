// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { ReactNode } from 'react'
import { Link } from '@tanstack/react-router'
import { HugeiconsIcon } from '@hugeicons/react'
import { TradeDownIcon, TradeUpIcon } from '@hugeicons/core-free-icons'

import { HintTip } from '@/components/hint-tip'
import { Badge, type BadgeProps } from '@/components/reui/badge'
import { Frame, FramePanel } from '@/components/reui/frame'
import { IconTile } from '@/components/shared/icon-tile'
import { cn } from '@/lib/utils'

/*
 * 带图标砖的指标卡：左上图标和名称，右上可选徽标，左下大数字，右下可选的一排小竖条
 * 表示按时间的计数。给了 href 整张卡就是链接，点进去看这个数背后的明细。
 */

export type MetricTone = 'success' | 'info' | 'warning' | 'destructive'

export interface MetricCardData {
  id: string
  title: string
  /** 第二行小字；名称已经说清楚时不用。 */
  detail?: string
  /** 为什么是这个数之类的长句，放进名称旁的问号。别和 href 同用：问号是按钮，不能嵌在链接里。 */
  hint?: string
  value: string
  icon: ReactNode
  badge?: { label: string; tone: MetricTone; trend?: 'up' | 'down' }
  sparkline?: number[]
  tone?: MetricTone
  href?: string
}

const BADGE: Record<MetricTone, BadgeProps['variant']> = {
  success: 'success-light',
  info: 'info-light',
  warning: 'warning-light',
  destructive: 'destructive-light',
}

const BAR: Record<MetricTone, string> = {
  success: 'bg-success/30',
  info: 'bg-info/30',
  warning: 'bg-warning/30',
  destructive: 'bg-destructive/30',
}

/** 竖条的最低高度（%），让很小的值也看得见。 */
const BAR_FLOOR = 16

function Bars({ values, tone }: { values: number[]; tone: MetricTone }) {
  const peak = Math.max(...values)
  // 全是 0 时画出来是一排等高的短条，像有数据，所以不画。
  if (!(peak > 0)) return null
  return (
    <div aria-hidden="true" className="flex h-10 items-end gap-0.5">
      {values.map((v, i) => (
        <span
          key={i}
          className={cn('w-1 rounded-full', BAR[tone])}
          style={{ height: `${Math.max(BAR_FLOOR, (v / peak) * 100)}%` }}
        />
      ))}
    </div>
  )
}

function Body({ m }: { m: MetricCardData }) {
  return (
    <FramePanel className="flex min-h-28 flex-col justify-between gap-3">
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 items-start gap-3">
          <IconTile icon={m.icon} />
          <div className="min-w-0 pt-0.5">
            <div className="flex min-w-0 items-center gap-1">
              <span className="truncate text-sm font-medium">{m.title}</span>
              {m.hint && <HintTip text={m.hint} />}
            </div>
            {m.detail && <div className="truncate text-xs text-muted-foreground">{m.detail}</div>}
          </div>
        </div>
        {m.badge && (
          <Badge variant={BADGE[m.badge.tone]}>
            {m.badge.trend && (
              <HugeiconsIcon
                aria-hidden="true"
                className="size-3"
                icon={m.badge.trend === 'up' ? TradeUpIcon : TradeDownIcon}
                strokeWidth={2}
              />
            )}
            {m.badge.label}
          </Badge>
        )}
      </div>
      <div className="flex items-end justify-between gap-2">
        <span className="min-w-0 text-xl font-semibold tracking-tight tabular-nums">{m.value}</span>
        {m.sparkline && m.sparkline.length > 0 && <Bars values={m.sparkline} tone={m.tone ?? 'info'} />}
      </div>
    </FramePanel>
  )
}

export function MetricGrid({ cards, className }: { cards: MetricCardData[]; className?: string }) {
  return (
    <div className={cn('grid gap-2 sm:grid-cols-2 @5xl:grid-cols-4 xl:gap-3', className)}>
      {cards.map((m) => {
        if (!m.href) {
          return (
            <Frame key={m.id}>
              <Body m={m} />
            </Frame>
          )
        }
        return (
          <Link
            key={m.id}
            to={m.href}
            data-testid={`metric-${m.id}`}
            className="block rounded-xl outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50 hover:[&_[data-slot=frame-panel]]:bg-accent/40"
          >
            <Frame className="h-full">
              <Body m={m} />
            </Frame>
          </Link>
        )
      })}
    </div>
  )
}
