// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { Cell, Pie, PieChart } from 'recharts'

import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from '@/components/ui/chart'
import { translate, uiLocale } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { componentsCopy } from '@/locales/components'

/*
 * 占比环：环心写总数，右边逐项列出数量和占比。
 * 时间范围由所在页面统一选，这张卡不再带自己的范围切换，免得同一页出现两个「现在」。
 */

export type DonutSlice = {
  key: string
  name: string
  count: number
  /** 自带语义色的类别（如严重度）在这里指定；不给就按顺序取图表色，超出五种从头循环。 */
  color?: string
}

/** 环的外径（px）。图、环心和左栏宽度都按它算。 */
const RING = 132

/* 变量名要写全：Tailwind 只输出源码里出现过完整名字的主题变量，拼出来的名字它看不到。 */
const SERIES = [
  'var(--color-chart-1)',
  'var(--color-chart-2)',
  'var(--color-chart-3)',
  'var(--color-chart-4)',
  'var(--color-chart-5)',
]
const seriesColor = (i: number) => SERIES[i % SERIES.length]

export function MixDonut({
  title,
  centerLabel,
  slices,
  emptyText = translate(componentsCopy, 'chartEmpty'),
  className,
}: {
  title: string
  /** 环心总数上方的小字。 */
  centerLabel: string
  slices: DonutSlice[]
  emptyText?: string
  className?: string
}) {
  const fmt = (n: number) => n.toLocaleString(uiLocale())
  const rows = slices.map((s, i) => ({ ...s, fill: s.color ?? seriesColor(i) }))
  const total = rows.reduce((n, r) => n + r.count, 0)
  const config: ChartConfig = {}
  // 只放 label：颜色由 Cell 的 fill 给。放了 color，ChartContainer 会写出
  // --color-<key>，key 为 info 时成了 --color-info: var(--color-info)，循环引用，扇区变黑。
  for (const r of rows) config[r.key] = { label: r.name }

  return (
    <Frame dense className={cn('@container w-full min-w-0', className)}>
      <FrameHeader className="gap-0.5">
        <FrameTitle className="text-balance">{title}</FrameTitle>
      </FrameHeader>
      <FramePanel className="flex flex-1 flex-col gap-2.5">
        {total > 0 ? (
          <div className="grid gap-6 @sm:grid-cols-[8.25rem_minmax(0,1fr)] @sm:items-center">
            <figure className="relative m-0 size-[8.25rem] shrink-0">
              <ChartContainer
                config={config}
                initialDimension={{ width: RING, height: RING }}
                aria-label={translate(componentsCopy, 'donutTotalAria', { title, total })}
                className="aspect-square size-[8.25rem]"
              >
                <PieChart margin={{ left: 2, top: 2, right: 2, bottom: 2 }}>
                  <ChartTooltip content={<ChartTooltipContent nameKey="name" hideLabel />} cursor={false} />
                  {/* 起点在左上，顺时针转满一圈。 */}
                  <Pie
                    data={rows}
                    nameKey="name"
                    dataKey="count"
                    startAngle={130}
                    endAngle={-230}
                    outerRadius={RING / 2 - 4}
                    innerRadius={RING / 2 - 19}
                    cornerRadius={3}
                    paddingAngle={1}
                    strokeWidth={2}
                    stroke="var(--color-background)"
                  >
                    {rows.map((r) => <Cell key={r.key} fill={r.fill} />)}
                  </Pie>
                </PieChart>
              </ChartContainer>
              <figcaption
                aria-hidden="true"
                className="pointer-events-none absolute inset-0 grid place-items-center"
              >
                <span className="flex size-[5.25rem] flex-col items-center justify-center rounded-full border border-dashed border-border/70 bg-background/90">
                  <span className="text-xs text-muted-foreground/70">{centerLabel}</span>
                  <span className="mt-0.5 text-sm font-semibold tabular-nums">{fmt(total)}</span>
                </span>
              </figcaption>
            </figure>

            <ul className="flex min-w-0 flex-1 flex-col divide-y">
              {rows.map((r) => (
                <li key={r.key} className="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-3 py-2">
                  <span className="flex min-w-0 items-center gap-2.5">
                    <span
                      aria-hidden="true"
                      style={{ backgroundColor: r.fill }}
                      className="size-3 shrink-0 rounded-full border-2 border-background shadow-sm"
                    />
                    <span className="truncate text-sm font-medium">{r.name}</span>
                  </span>
                  <span className="text-sm font-medium tabular-nums">{fmt(r.count)}</span>
                  <span className="w-10 text-right text-xs text-muted-foreground/70 tabular-nums">
                    {Math.round((r.count / total) * 100)}%
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="py-10 text-center text-sm text-muted-foreground">{emptyText}</p>
        )}
      </FramePanel>
    </Frame>
  )
}
