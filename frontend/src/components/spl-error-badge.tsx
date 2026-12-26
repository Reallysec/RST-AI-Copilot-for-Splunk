// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { Badge } from '@/components/reui/badge'
import { useT } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { componentsCopy } from '@/locales/components'

/**
 * One mark on an advice SPL snippet (backend copilot_splcheck): the parser
 * rejected it (kind "syntax", or no kind in records archived before 2.0.17), or
 * it names an index the analyst doesn't have / that has no events.
 */
export interface SplCheckItem {
  spl: string
  kind?: 'syntax' | 'index_missing' | 'index_empty'
  error?: string
  index?: string
}

const KINDS = {
  syntax: { label: 'splSyntaxError', title: 'splSyntaxErrorTitle', variant: 'destructive-light' },
  index_missing: { label: 'splIndexMissing', title: 'splIndexMissingTitle', variant: 'destructive-light' },
  index_empty: { label: 'splIndexEmpty', title: 'splIndexEmptyTitle', variant: 'warning-light' },
} as const

function kindOf(i: unknown): keyof typeof KINDS | null {
  const v = i as SplCheckItem | null
  if (typeof v?.spl !== 'string') return null
  if ((v.kind ?? 'syntax') === 'syntax') return typeof v.error === 'string' ? 'syntax' : null
  return v.kind && v.kind in KINDS && typeof v.index === 'string' ? v.kind : null
}

/*
 * 建议文字里那段 SPL 让 Splunk 自己的解析器（不执行）拒了，标「语法错误」；
 * 写的索引在分析员能看到的索引里没有，标「无此索引或无权限」；索引在但没有事件，标
 * 「索引无数据」。每种一个徽标，悬停看是哪段、哪个索引、解析器怎么说。归档记录
 * 原样带着这份结果；旧记录没有 kind 按语法错误算，形状不对的值什么都不标。
 */
export function SplErrorBadge({ items, className }: { items?: unknown; className?: string }) {
  const t = useT(componentsCopy)
  const list = Array.isArray(items) ? items : []
  const badges = (Object.keys(KINDS) as (keyof typeof KINDS)[]).flatMap((kind) => {
    const mine = list.filter((i): i is SplCheckItem => kindOf(i) === kind)
    if (!mine.length) return []
    const k = KINDS[kind]
    const detail = mine.map((i) => t(k.title, { spl: i.spl, error: i.error ?? '', index: i.index ?? '' })).join('\n\n')
    // The title tooltip is for the mouse only (aria-hidden): screen readers get the
    // label + detail once, from the sr-only copy, not again as the title.
    return [
      <Badge key={kind} size="sm" variant={k.variant} className={cn('ml-1.5 align-middle', className)}
        title={detail} aria-hidden>
        {t(k.label)}
      </Badge>,
      <span key={`${kind}-sr`} className="sr-only">{`${t(k.label)}: ${detail}`}</span>,
    ]
  })
  return badges.length ? <>{badges}</> : null
}
