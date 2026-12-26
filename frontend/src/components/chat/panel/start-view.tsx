// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useState, type ReactNode } from 'react'
import {
  ArrowDown01Icon,
  Cancel01Icon,
  CornerDownLeftIcon,
  Delete02Icon,
  Loading03Icon,
  MessageSquareIcon,
  PinIcon,
  SparklesIcon,
} from '@hugeicons/core-free-icons'

import { Badge } from '@/components/reui/badge'
import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { Button } from '@/components/ui/button'
import { Item } from '@/components/ui/item'
import { translate } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { commonCopy } from '@/locales/common'
import { componentsCopy, type ComponentsKey } from '@/locales/components'
import { Glyph } from './bits'
import { ThreadTag } from './thread-menu'
import type { StarterCard, StarterTab, ThreadItem } from './types'

/** 起始页只给几条最近的会话，完整列表在头部的会话菜单里。 */
const RECENT_COUNT = 4

const ROW = 'flex w-full items-center gap-3 px-3 py-2.5 text-start text-sm hover:bg-accent/50'
const QUIET_ROW = cn(ROW, 'text-muted-foreground hover:text-foreground')
const ENTER_MARK = 'size-4 shrink-0 opacity-40 transition-opacity group-hover/opt:opacity-100'

const t = (key: ComponentsKey, vars?: Record<string, string>) => translate(componentsCopy, key, vars)

export interface StartViewProps {
  heading: string
  /** 标题上方的产品部件，本产品放上手清单和运营概览。 */
  overview?: ReactNode
  askBox: ReactNode
  tabs: StarterTab[]
  threads: ThreadItem[]
  onAsk: (question: string) => void
  /** 把一句话放进提问框让人接着写。 */
  onDraft: (text: string) => void
  onOpenThread: (id: string) => void
  /** 不给就不画删除键。 */
  onDeleteThread?: (id: string) => void
}

/*
 * 还没提问时的页面，自上而下：今天有什么要处理（overview）→ 标题 → 提问框 →
 * 示例问题 → 最近的会话。
 */
export function StartView(props: StartViewProps) {
  const { tabs, threads, onAsk } = props
  const [tabKey, setTabKey] = useState(tabs[0]?.key)
  const [openCard, setOpenCard] = useState<string>()

  // 「让 AI 再想几个角度」的结果和忙碌状态放在这一层、按卡的 text 记：卡片收起、
  // 切到别的卡或别的栏都不丢，请求进行中也不会因为切走而再发一个。
  const [aiAngles, setAiAngles] = useState<Record<string, string[]>>({})
  const [thinkingFor, setThinkingFor] = useState<string>()
  const [angleProblem, setAngleProblem] = useState<string>()

  const tab = tabs.find((x) => x.key === tabKey) ?? tabs[0]
  const lone = tabs.length === 1
  const expanded = tab?.cards.find((c) => c.angles && c.text === openCard)
  const pinnedFirst = [...threads.filter((x) => x.pinned), ...threads.filter((x) => !x.pinned)]

  async function suggest(card: StarterCard) {
    if (!card.suggest || thinkingFor !== undefined) return
    const id = card.text
    setThinkingFor(id)
    setAngleProblem(undefined)
    let got = 0
    try {
      const known = (card.angles ?? []).map((a) => a.label).concat(aiAngles[id] ?? [])
      await card.suggest(known, (text) => {
        got++
        setAiAngles((all) => ({ ...all, [id]: [...(all[id] ?? []), text] }))
      })
      if (got === 0) setAngleProblem(t('starterMoreAnglesNone'))
    } catch (err) {
      setAngleProblem(err instanceof Error ? err.message : String(err))
    } finally {
      setThinkingFor(undefined)
    }
  }

  return (
    <div className="mx-auto flex min-h-full w-full max-w-2xl flex-col justify-center px-4 py-6 sm:px-6">
      {props.overview && <div className="mb-5">{props.overview}</div>}
      <h2 className="text-center text-2xl font-semibold tracking-tight text-balance">{props.heading}</h2>
      <div className="mt-5">{props.askBox}</div>

      {/* 只有一栏时不画分段按钮，把栏名当一句居中的小标题。 */}
      {lone && <p className="mt-6 text-center text-xs text-muted-foreground">{tabs[0].title}</p>}
      {tabs.length > 1 && (
        <div className="mt-5 flex flex-wrap gap-2">
          {tabs.map((x) => (
            <TabChip
              key={x.key}
              tab={x}
              on={x.key === tab?.key}
              onPick={() => {
                setTabKey(x.key)
                setOpenCard(undefined)
              }}
            />
          ))}
        </div>
      )}

      {/* 示例卡比上面那一列宽，lg 起左右各伸出 8rem，六张卡三列两行。 */}
      <div className={cn('grid gap-3 sm:grid-cols-3 lg:-mx-32', lone ? 'mt-3' : 'mt-5')}>
        {tab?.cards.map((card) => {
          const isOpen = openCard === card.text
          const press = card.angles ? () => setOpenCard(isOpen ? undefined : card.text) : () => onAsk(card.text)
          return <CardButton key={card.text} card={card} open={isOpen} onPress={press} />
        })}
      </div>

      {expanded?.angles && (
        <Frame className="mt-3 w-full lg:-mx-32 lg:w-auto" spacing="sm" dense>
          <FrameHeader className="flex-row items-center justify-between gap-3 py-2">
            <FrameTitle className="text-sm">{t('starterOptionsTitle', { question: expanded.label })}</FrameTitle>
            <Button onClick={() => setOpenCard(undefined)} aria-label={t('starterOptionsClose')} size="icon-sm" variant="ghost">
              <Glyph of={Cancel01Icon} className="size-3.5" />
            </Button>
          </FrameHeader>
          <FramePanel className="p-0">
            <ul className="divide-y divide-border">
              {expanded.angles.map((a) => (
                <AngleRow key={a.text} text={a.label} scope={a.scope} onPick={() => onAsk(a.text)} />
              ))}
              {(aiAngles[expanded.text] ?? []).map((text) => (
                // AI 给的只是一个角度，单独发出去缺主语，接在原问题后面。
                <AngleRow key={text} text={text} fromAi onPick={() => onAsk(expanded.label + t('starterAngleJoin') + text)} />
              ))}
              {expanded.suggest && (
                <li>
                  <SuggestRow busy={thinkingFor === expanded.text} problem={angleProblem} onPress={() => void suggest(expanded)} />
                </li>
              )}
              <li>
                <button
                  className={QUIET_ROW}
                  type="button"
                  onClick={() => {
                    props.onDraft(expanded.label)
                    setOpenCard(undefined)
                  }}
                >
                  <span className="min-w-0 flex-1">{t('starterOptionsCustom')}</span>
                </button>
              </li>
            </ul>
          </FramePanel>
        </Frame>
      )}

      {pinnedFirst.length > 0 && (
        <Recent items={pinnedFirst.slice(0, RECENT_COUNT)} onOpen={props.onOpenThread} onDelete={props.onDeleteThread} />
      )}
    </div>
  )
}

function TabChip({ tab, on, onPick }: { tab: StarterTab; on: boolean; onPick: () => void }) {
  const look = on
    ? 'border-foreground/20 bg-foreground/8 font-medium text-foreground'
    : 'text-muted-foreground hover:bg-foreground/5 hover:text-foreground'
  return (
    <Button
      className={cn('rounded-full font-normal transition-colors [&_svg]:size-3.5', look)}
      aria-pressed={on}
      onClick={onPick}
      variant="outline"
      size="sm"
    >
      {tab.icon}
      {tab.title}
    </Button>
  )
}

function CardButton({ card, open, onPress }: { card: StarterCard; open: boolean; onPress: () => void }) {
  const expands = card.angles !== undefined
  return (
    <Item
      className={cn('group/prompt h-full items-start p-3 text-start hover:bg-accent/50', open && 'border-foreground/30 bg-accent/50')}
      aria-expanded={expands ? open : undefined}
      render={<button type="button" />}
      onClick={onPress}
      variant="outline"
    >
      {/* 大字是人会怎么问，小字是它实际会去查什么。 */}
      <span className="flex min-w-0 flex-1 flex-col gap-1">
        <span className="text-sm/5 font-medium text-foreground">{card.label}</span>
        {card.hint && <span className="text-xs/4 text-muted-foreground">{card.hint}</span>}
      </span>
      {/* 会展开的卡用向下的箭头，直接发送的卡用回车。 */}
      <Glyph
        of={expands ? ArrowDown01Icon : CornerDownLeftIcon}
        className={cn(
          'mt-0.5 size-4 shrink-0 opacity-40 transition-all group-hover/prompt:opacity-100',
          expands && open && 'rotate-180 opacity-100',
        )}
      />
    </Item>
  )
}

function AngleRow({ text, scope, fromAi, onPick }: { text: string; scope?: string; fromAi?: boolean; onPick: () => void }) {
  return (
    <li>
      <button className={cn('group/opt', ROW)} type="button" onClick={onPick}>
        <span className="min-w-0 flex-1 text-foreground">{text}</span>
        {scope && <span className="hidden shrink-0 font-mono text-11 text-muted-foreground sm:inline">{scope}</span>}
        {fromAi && <Badge size="xs" variant="info-light">AI</Badge>}
        <Glyph of={CornerDownLeftIcon} className={ENTER_MARK} />
      </button>
    </li>
  )
}

function SuggestRow({ busy, problem, onPress }: { busy: boolean; problem?: string; onPress: () => void }) {
  return (
    <button className={cn(QUIET_ROW, 'gap-2 disabled:opacity-60')} type="button" disabled={busy} onClick={onPress}>
      <Glyph of={busy ? Loading03Icon : SparklesIcon} className={cn('size-3.5 shrink-0', busy && 'animate-spin')} />
      <span className="min-w-0 flex-1">{t(busy ? 'starterMoreAnglesBusy' : 'starterMoreAngles')}</span>
      {problem && <span className="text-xs text-destructive">{problem}</span>}
    </button>
  )
}

function Recent({ items, onOpen, onDelete }: { items: ThreadItem[]; onOpen: (id: string) => void; onDelete?: (id: string) => void }) {
  return (
    <section className="-mx-2 mt-6 flex flex-col gap-1.5">
      <h3 className="px-2 text-xs font-medium text-muted-foreground">{t('recentThreads')}</h3>
      {/* 行与行紧贴，只有时间和标签退一档颜色，标题保持正文对比度。 */}
      <ul className="flex flex-col">
        {items.map((item) => (
          <RecentRow key={item.id} item={item} onOpen={() => onOpen(item.id)} onDelete={onDelete && (() => onDelete(item.id))} />
        ))}
      </ul>
    </section>
  )
}

/** 删除键不能套在按钮里，所以行是 li，主体和删除各是一个按钮；删除悬停或聚焦时才显形。 */
function RecentRow({ item, onOpen, onDelete }: { item: ThreadItem; onOpen: () => void; onDelete?: () => void }) {
  const remove = onDelete && (
    <Button
      className="text-muted-foreground opacity-0 transition-opacity hover:text-destructive focus-visible:opacity-100 group-hover/thread:opacity-100 group-focus-within/thread:opacity-100"
      aria-label={t('deleteThreadAria', { title: item.title })}
      title={translate(commonCopy, 'delete')}
      onClick={onDelete}
      size="icon-sm"
      variant="ghost"
    >
      <Glyph of={Delete02Icon} className="size-3.5" />
    </Button>
  )
  return (
    <li className="group/thread flex items-center gap-1">
      <Button className="h-8 min-w-0 flex-1 justify-start gap-2.5 px-2 font-normal [&_svg]:size-3.5 [&_svg]:text-muted-foreground" onClick={onOpen} variant="ghost">
        <Glyph of={item.pinned ? PinIcon : MessageSquareIcon} />
        <span className="min-w-0 flex-1 truncate text-start">{item.title}</span>
        {item.tag && <ThreadTag text={item.tag} className="max-w-32" />}
        <span className="w-14 shrink-0 text-end text-xs text-muted-foreground tabular-nums">{item.when}</span>
      </Button>
      {remove}
    </li>
  )
}
