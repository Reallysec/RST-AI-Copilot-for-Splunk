// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useState, type ReactNode } from 'react'
import { Area, AreaChart, XAxis, YAxis } from 'recharts'

import { IconTile } from '@/components/shared/icon-tile'
import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { ChartContainer, ChartTooltip, type ChartConfig } from '@/components/ui/chart'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { translate, uiLocale } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { componentsCopy } from '@/locales/components'

/*
 * 一段时间的走势：可选的时间范围标签、一排小指标、一张面积图。
 * 标签就是这张图的范围筛选（调用审计页上它就是全页的时间范围），所以放在卡头。
 * 小指标只报当前窗口的数，不画环比：这些页面一次只看一个窗口，没有可比的上一段。
 */

export type TrendStat = {
  id: string
  label: string
  value: string
  /** 数字后面的补充说明。 */
  note?: string
  tone?: 'default' | 'destructive'
  icon: ReactNode
}

export type TrendPoint = { period: string; value: number }

/** 面积从横轴长出来的时长。 */
const GROW_MS = 850
const CHART_H = 'h-[220px]'

type TipProps = { active?: boolean; label?: string; payload?: { value: number }[]; unit: string }

function Tip({ active, label, payload, unit }: TipProps) {
  const v = payload?.[0]?.value
  if (!active || v === undefined) return null
  return (
    <div className="rounded-lg border bg-popover px-3 py-2 text-popover-foreground shadow-md">
      <span className="block text-xs text-muted-foreground">{label}</span>
      <span className="block text-sm font-medium tabular-nums">
        {v.toLocaleString(uiLocale())} {unit}
      </span>
    </div>
  )
}

/** 先交给图表一组全 0 的点，下一帧再换成真实数据，曲线就是从横轴升起来的。 */
function useGrowIn(points: TrendPoint[]) {
  const flat = (ps: TrendPoint[]) => ps.map((p) => ({ period: p.period, value: 0 }))
  const [shown, setShown] = useState<TrendPoint[]>(() => flat(points))
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- the flat frame has to be painted before the real one
    setShown(flat(points))
    const id = requestAnimationFrame(() => setShown(points))
    return () => cancelAnimationFrame(id)
  }, [points])
  return shown
}

function TrendArea({ points, unit }: { points: TrendPoint[]; unit: string }) {
  const shown = useGrowIn(points)
  const config: ChartConfig = { value: { label: unit, color: 'var(--color-primary)' } }
  const stroke = 'var(--color-value)'
  return (
    <ChartContainer config={config} className={cn(CHART_H, 'w-full')}>
      <AreaChart data={shown} margin={{ top: 5, right: 5, bottom: 5, left: 5 }}>
        <defs>
          <linearGradient id="trend-fill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor={stroke} stopOpacity={0.3} />
            <stop offset="100%" stopColor={stroke} stopOpacity={0.05} />
          </linearGradient>
        </defs>
        <YAxis hide />
        <XAxis
          dataKey="period"
          tickLine={false}
          axisLine={false}
          minTickGap={24}
          tickMargin={8}
          tick={{ fill: 'var(--color-muted-foreground)', fontSize: 12 }}
        />
        <ChartTooltip content={<Tip unit={unit} />} />
        <Area
          dataKey="value"
          type="monotone"
          fill="url(#trend-fill)"
          stroke={stroke}
          strokeWidth={2}
          dot={false}
          activeDot={{ r: 5, strokeWidth: 2, fill: stroke, stroke: 'var(--color-background)' }}
          isAnimationActive
          animationBegin={0}
          animationDuration={GROW_MS}
          animationEasing="ease-out"
        />
      </AreaChart>
    </ChartContainer>
  )
}

function StatRow({ stats }: { stats: TrendStat[] }) {
  return (
    <div className="flex flex-wrap items-center gap-x-10 gap-y-4">
      {stats.map((s) => (
        <div key={s.id} className="flex items-center gap-3">
          <IconTile icon={s.icon} size="lg" />
          <div className="space-y-px">
            <span className="block text-sm text-muted-foreground">{s.label}</span>
            <div className="flex items-center gap-2">
              <span className={cn('text-base font-semibold tabular-nums', s.tone === 'destructive' && 'text-destructive')}>
                {s.value}
              </span>
              {s.note ? <span className="text-sm text-muted-foreground">{s.note}</span> : null}
            </div>
          </div>
        </div>
      ))}
    </div>
  )
}

/** 卡头右边的时间范围。 */
function RangeTabs(props: { options: { value: string; label: string }[]; value?: string; onChange?: (v: string) => void }) {
  const { options, value, onChange } = props
  return (
    <Tabs className="shrink-0 pt-0.5" value={value} onValueChange={(v) => onChange?.(String(v))}>
      <TabsList>
        {options.map(({ value: v, label }) => (
          <TabsTrigger key={v} value={v} className="px-3.5">
            {label}
          </TabsTrigger>
        ))}
      </TabsList>
    </Tabs>
  )
}

export function TrendCard({
  title,
  tabs = [],
  activeTab,
  onTabChange,
  stats = [],
  points,
  valueLabel,
  empty,
  className,
}: {
  title: string
  tabs?: { value: string; label: string }[]
  activeTab?: string
  onTabChange?: (value: string) => void
  /** 数字已经在同一屏别处出现时不传。 */
  stats?: TrendStat[]
  points: TrendPoint[]
  /** 浮层里数字后面的单位。 */
  valueLabel: string
  /** 窗口里没有数据时代替图表显示。 */
  empty?: ReactNode
  className?: string
}) {
  const withTabs = tabs.length > 0
  return (
    // min-w-0：不然手机上这张卡会被时间范围标签撑宽，超出部分被父级裁掉看不见。
    <Frame dense className={cn('w-full min-w-0', className)}>
      {/* 有标签时卡头横排并允许换行，窄卡里标题不会被挤成一个字一行；
          底部多 2px 抵消卡头下边线带来的不对称。 */}
      <FrameHeader
        className={
          withTabs
            ? 'flex-row flex-wrap items-center justify-between gap-3 pb-[calc(var(--frame-panel-header-py)+2px)]'
            : 'gap-0.5'
        }
      >
        <FrameTitle className="text-balance">{title}</FrameTitle>
        {withTabs ? <RangeTabs options={tabs} value={activeTab} onChange={onTabChange} /> : null}
      </FrameHeader>

      <FramePanel className="flex flex-1 flex-col gap-2.5">
        {stats.length > 0 ? <StatRow stats={stats} /> : null}
        {points.length > 0 ? (
          <TrendArea points={points} unit={valueLabel} />
        ) : (
          <div className={cn(CHART_H, 'flex items-center justify-center text-sm text-muted-foreground')}>
            {empty ?? translate(componentsCopy, 'chartEmpty')}
          </div>
        )}
      </FramePanel>
    </Frame>
  )
}
