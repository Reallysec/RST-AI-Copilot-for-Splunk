// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useState } from 'react'
import { ChevronDownIcon, PlusIcon } from '@hugeicons/core-free-icons'

import { Badge } from '@/components/reui/badge'
import { Button } from '@/components/ui/button'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { Spinner } from '@/components/ui/spinner'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { translate } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { componentsCopy } from '@/locales/components'
import { Glyph, Tip } from './bits'
import type { ThreadItem } from './types'

type View = 'all' | 'pinned' | 'today' | 'earlier'

const VIEWS = [
  ['all', 'threadAll'],
  ['pinned', 'threadPinned'],
  ['today', 'threadToday'],
  ['earlier', 'threadEarlier'],
] as const

const viewLabel = (v: View) => translate(componentsCopy, VIEWS.find(([id]) => id === v)![1])

/** 某个视图下有哪些会话。「全部」另行分段，见 allSections。 */
function inView(list: ThreadItem[], v: Exclude<View, 'all'>): ThreadItem[] {
  if (v === 'pinned') return list.filter((x) => x.pinned)
  return list.filter((x) => x.bucket === v)
}

/** 「全部」页的分段：置顶的在前，其余按今天 / 更早分开，空段不画。 */
function allSections(list: ThreadItem[]): [View, ThreadItem[]][] {
  const loose = list.filter((x) => !x.pinned)
  const out: [View, ThreadItem[]][] = [
    ['pinned', inView(list, 'pinned')],
    ['today', inView(loose, 'today')],
    ['earlier', inView(loose, 'earlier')],
  ]
  return out.filter(([, rows]) => rows.length > 0)
}

export interface ThreadMenuProps {
  title: string
  threads: ThreadItem[]
  currentId: string
  busy: boolean
  /** 正在生成的那个会话这一刻在做什么，写在它那一行下面。 */
  step: string
  onOpen: (id: string) => void
  onNew: () => void
}

/**
 * 头部左侧：写着当前会话的名字，点开切到别的会话。弹层里有 tab 栏，所以用
 * popover 而不是 menu（menu 里不能放 tablist），每一行都是普通按钮。
 */
export function ThreadMenu({ title, threads, currentId, busy, step, onOpen, onNew }: ThreadMenuProps) {
  const [shown, setShown] = useState(false)
  const [view, setView] = useState<View>('all')
  const plusLabel = translate(componentsCopy, 'newThreadAria')

  const pick = (id: string) => {
    setShown(false)
    onOpen(id)
  }
  const rows = (list: ThreadItem[]) =>
    list.map((t) => (
      <ThreadRow key={t.id} item={t} current={t.id === currentId} step={busy && t.id === currentId ? step : null} onPick={pick} />
    ))
  const scrollArea = 'min-h-0 flex-1 overflow-y-auto p-2'

  /** 一个 tab 下的列表。「全部」按段分开，其余直接列。 */
  const panel = (v: View) => {
    if (v !== 'all') return <div className="flex flex-col gap-1">{rows(inView(threads, v))}</div>
    if (threads.length === 0) {
      return <p className="px-2 py-6 text-center text-xs text-muted-foreground">{translate(componentsCopy, 'noThreads')}</p>
    }
    return allSections(threads).map(([id, list]) => (
      <section key={id} className="flex flex-col gap-1 pt-3 first:pt-0">
        <span className="px-2 text-xs text-muted-foreground">{viewLabel(id)}</span>
        {rows(list)}
      </section>
    ))
  }

  const panels = VIEWS.map(([id]) => (
    <TabsContent value={id} key={id} className={scrollArea}>
      {panel(id)}
    </TabsContent>
  ))

  return (
    <Popover onOpenChange={setShown} open={shown}>
      {/* 按钮默认不收缩；这里放开，标题太长时截断，不把右边的按钮挤出去。 */}
      <PopoverTrigger
        render={
          <Button
            aria-label={translate(componentsCopy, 'threadSwitcher', { title })}
            className="-ms-1 min-w-0 shrink gap-1.5 px-2 font-medium"
            size="sm"
            variant="ghost"
          />
        }
      >
        <span className="truncate min-w-0">{title}</span>
        <Glyph of={ChevronDownIcon} className="opacity-60" inlineEnd />
      </PopoverTrigger>
      {/* 关上就卸载，正在生成的那一行不会在看不见的地方一直转。 */}
      <PopoverContent className="flex max-h-96 w-84 max-w-(--available-width) flex-col p-0" align="start">
        <Tabs className="flex min-h-0 flex-1 flex-col gap-0" value={view} onValueChange={(v) => setView(v as View)}>
          {/* tab 栏不滚，滚动全交给下面的列表，行不会从它底下穿过去。 */}
          <div className="flex h-11 shrink-0 items-center gap-1 border-b border-border px-2">
            {/* 零内边距、满高的 trigger，下划线正好压在这一条的底边上。 */}
            <TabsList className="h-full gap-0 p-0" variant="line">
              {VIEWS.map(([id]) => (
                <TabsTrigger className="h-full! flex-none px-2 after:-bottom-px!" value={id} key={id}>
                  {viewLabel(id)}
                </TabsTrigger>
              ))}
            </TabsList>
            <Tip
              tip={plusLabel}
              on={
                <Button
                  onClick={() => {
                    setShown(false)
                    onNew()
                  }}
                  aria-label={plusLabel}
                  className="ms-auto"
                  size="icon-sm"
                  variant="ghost"
                />
              }
            >
              <Glyph of={PlusIcon} />
            </Tip>
          </div>

          {panels}
        </Tabs>
      </PopoverContent>
    </Popover>
  )
}

function ThreadRow({ item, current, step, onPick }: { item: ThreadItem; current: boolean; step: string | null; onPick: (id: string) => void }) {
  let below = null
  if (step !== null) {
    below = (
      <span className="flex min-w-0 items-center gap-1.5 text-11/4 text-muted-foreground">
        <Spinner className="shrink-0 size-3" />
        <span className="min-w-0 truncate">{step}</span>
      </span>
    )
  } else if (item.tag) {
    below = <ThreadTag text={item.tag} className="self-start" />
  }
  return (
    // 高度随内容：没有标签的行只占紧凑的一行。
    <Button
      onClick={() => onPick(item.id)}
      aria-current={current ? 'true' : undefined}
      variant={current ? 'secondary' : 'ghost'}
      className="w-full h-auto flex-col items-stretch justify-center gap-0.5 px-2 py-1.5 font-normal text-sm"
    >
      <span className="flex min-w-0 items-center gap-2">
        <span className="flex-1 min-w-0 truncate text-start">{item.title}</span>
        <span className="w-14 shrink-0 text-end text-11 text-muted-foreground tabular-nums">{item.when}</span>
      </span>
      {below}
    </Button>
  )
}

/** 会话行上的小标签（「上次失败」「4 轮」），菜单和起始页用同一个样子。 */
export function ThreadTag({ text, className }: { text: string; className?: string }) {
  return (
    <Badge className={cn('min-w-0 max-w-full font-mono font-normal text-muted-foreground', className)} variant="outline" size="sm">
      <span className="min-w-0 truncate">{text}</span>
    </Badge>
  )
}
