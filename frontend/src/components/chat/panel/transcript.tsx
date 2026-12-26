// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { CopyIcon, SparklesIcon, ThumbsDownIcon, ThumbsUpIcon } from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import { Badge } from '@/components/reui/badge'
import { highlightCode } from '@/components/reui/code-block/code-block-highlight'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Button } from '@/components/ui/button'
import { translate } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { commonCopy } from '@/locales/common'
import { componentsCopy } from '@/locales/components'
import { Glyph } from './bits'
import { PartView } from './message-parts'
import { ASSISTANT_NAME, type ChatEntry, type ChatLog, type MessagePart } from './types'
import { useReveal } from './use-reveal'

export interface TranscriptProps {
  log: ChatLog
  title: string
  busy: boolean
  /** 屏幕上不写，给读屏播报当前步骤。 */
  step: string
  /** 正在逐字出现的那条回答。 */
  typingId?: string | null
  /** 进行中的那条被用户停下了。 */
  halted?: boolean
  /** 被停下过的回答，以后一直停在当时的样子。 */
  haltedIds?: readonly string[]
  onTyped?: () => void
}

/*
 * 一问一答的记录。页面整体滚动，这里没有自己的滚动区；跟随到底部由
 * useFollowWindow 推窗口完成。
 */
export function Transcript({ log, title, busy, step, typingId = null, halted = false, haltedIds = [], onTyped }: TranscriptProps) {
  // 提前把高亮器热起来，否则第一段流式代码一路都是素的，最后才上色。
  useEffect(() => {
    void highlightCode('const ready = true', { language: 'typescript' })
  }, [])
  useFollowWindow(log.entries.length)

  const live = log.inFlight
  const blocks: ReactNode[] = []
  for (const run of bySpeaker(log.entries)) {
    const tailId = run[run.length - 1].id
    const typing = typingId !== null && run.some((e) => e.id === typingId)
    blocks.push(
      // 只淡入不位移：位移会让跟随滚动量错高度。
      <div className="min-w-0 shrink-0 animate-in fade-in-0 duration-300 ease-out motion-reduce:animate-none" key={run[0].id}>
        {run[0].role === 'assistant' ? (
          <Reply entries={run} typing={typing} halted={haltedIds.includes(tailId)} onTyped={typing ? onTyped : undefined} />
        ) : (
          <Question entries={run} />
        )}
      </div>,
    )
  }
  if (live) {
    // 正常跑完的回答补上收尾那句；被停下的只留已经写出来的部分。
    const finished = !busy && !halted && live.ending
    const parts = finished ? withEnding(live.parts, live.ending!) : live.parts
    blocks.push(
      <div className="min-w-0 shrink-0" key="in-flight">
        <Reply entries={[{ id: 'in-flight', time: live.time, parts }]} typing={busy} halted={halted} onTyped={onTyped} />
      </div>,
    )
  }

  return (
    <div className="relative flex min-h-0 w-full flex-1 flex-col">
      <div className="w-full min-w-0" role="region" tabIndex={0} aria-label={translate(componentsCopy, 'messagesRegion')}>
        {/* 对话列放宽到 6xl：回答里是多列的结果表，窄列下得横向拖。 */}
        <div
          className="mx-auto flex min-h-full w-full max-w-6xl min-w-0 flex-col gap-6 px-4 py-6 sm:px-6"
          aria-busy={busy}
          aria-relevant="additions"
          role="log"
        >
          <MobileTitle title={title} busy={busy} />
          {log.day && <Rule>{log.day}</Rule>}
          {log.compactedNote && <Rule>{log.compactedNote}</Rule>}
          {blocks}
        </div>
      </div>
      {/* 记录在 aria-busy 时不会被念，进行中的步骤从外面单独播报。 */}
      <p className="sr-only" aria-live="polite" role="status">
        {busy ? (live?.step ?? step) : ''}
      </p>
    </div>
  )
}

function withEnding(parts: MessagePart[], ending: string): MessagePart[] {
  const last = parts.length - 1
  return parts.map((p, i) => (i === last && p.kind === 'text' ? { kind: 'text', text: p.text + ending } : p))
}

/** md 以下头部放不下标题，放在记录最上面，跟着一起滚走。 */
function MobileTitle({ title, busy }: { title: string; busy: boolean }) {
  // 外层在桌面上也占一格（高度 0），记录顶端因此多出一个 gap-6，和改写前的留白一致。
  return (
    <div className="min-w-0 shrink-0">
      <div className="flex gap-2 items-center md:hidden">
        <h1 className="flex-1 min-w-0 truncate text-base font-semibold tracking-tight">{title}</h1>
        {busy && (
          <Badge size="sm" variant="primary-light">
            {translate(componentsCopy, 'inProgress')}
          </Badge>
        )}
      </div>
    </div>
  )
}

/** 同一个人连着说的几条归到一个头像下面。 */
function bySpeaker(entries: ChatEntry[]): ChatEntry[][] {
  const runs: ChatEntry[][] = []
  let prev: ChatEntry | undefined
  for (const e of entries) {
    const same = prev !== undefined && prev.role === e.role && prev.author?.label === e.author?.label
    if (same) runs[runs.length - 1].push(e)
    else runs.push([e])
    prev = e
  }
  return runs
}

/** 两侧一条细线、中间一句话的分隔行。 */
function Rule({ children }: { children: ReactNode }) {
  const line = <span className="h-px min-w-0 flex-1 bg-border" aria-hidden />
  return (
    <div className="flex min-h-4 w-full items-center gap-3 text-sm text-muted-foreground">
      {line}
      <span className="flex-none text-center wrap-break-word">{children}</span>
      {line}
    </div>
  )
}

/*
 * 窗口级跟随底部：人本来就在底部附近才跟，往上翻了就不打扰。发出新一句（消息数
 * 变化）时无条件到底。起始页（0 条）不跟，矮屏上一进来就会看不到标题。
 */
function useFollowWindow(count: number) {
  const atBottom = useRef(true)
  const toBottom = () => window.scrollTo({ top: document.documentElement.scrollHeight })
  useEffect(() => {
    const measure = () => {
      const gap = document.documentElement.scrollHeight - window.innerHeight - window.scrollY
      atBottom.current = gap <= 160
    }
    window.addEventListener('scroll', measure, { passive: true })
    return () => window.removeEventListener('scroll', measure)
  }, [])
  useEffect(() => {
    if (count > 0) {
      atBottom.current = true
      toBottom()
    }
  }, [count])
  // 故意不写依赖：结果、展开的表、进度都会改变高度，每次渲染后都看一眼。
  useEffect(() => {
    if (count > 0 && atBottom.current) toBottom()
  })
}

/** 复制时一轮消息拼成的纯文本：文字、代码原文、文件名、图片说明。 */
function asPlainText(entries: { parts: MessagePart[] }[]): string {
  const textOf = (p: MessagePart) => {
    if (p.kind === 'text') return p.text
    if (p.kind === 'code') return p.source
    if (p.kind === 'file') return p.label
    if (p.kind === 'image') return p.caption
    return ''
  }
  return entries
    .flatMap((e) => e.parts.map(textOf))
    .filter((s) => s !== '')
    .join('\n\n')
}

async function copyEntries(entries: { parts: MessagePart[] }[]) {
  try {
    await navigator.clipboard.writeText(asPlainText(entries))
    toast(translate(commonCopy, 'copied'))
  } catch {
    toast.error(translate(componentsCopy, 'copyFailed'))
  }
}

/** 消息下面那一排：时间和按钮。悬停或键盘聚焦时才出现，触屏（md 以下）一直显示，占位始终保留。 */
function TurnTools({ time, children }: { time: string; children: ReactNode }) {
  return (
    <span className="pointer-events-none flex items-center gap-0.5 opacity-0 transition-opacity group-hover/turn:pointer-events-auto group-hover/turn:opacity-100 focus-within:pointer-events-auto focus-within:opacity-100 max-md:pointer-events-auto max-md:opacity-100">
      <span className="pe-1 text-xs text-muted-foreground tabular-nums">{time}</span>
      {children}
    </span>
  )
}

/** 消息下方的小图标按钮。`on` 只给开关型的（赞、踩），带 aria-pressed；一次性的动作不给。 */
function ToolButton({ label, icon, on, onPress }: { label: string; icon: Parameters<typeof Glyph>[0]['of']; on?: boolean; onPress: () => void }) {
  return (
    <Button className={cn(on && 'text-primary')} onClick={onPress} aria-pressed={on} aria-label={label} size="icon-xs" variant="ghost">
      <Glyph of={icon} />
    </Button>
  )
}

/** 头像外面那一圈：提问一侧贴底（上移让开下面那排按钮），回答一侧贴顶。 */
function Face({ bottom, children }: { bottom?: boolean; children: ReactNode }) {
  const place = bottom ? 'self-end -translate-y-8' : 'self-start'
  return (
    <div className={cn('flex w-fit min-w-8 shrink-0 items-center justify-center overflow-hidden rounded-full bg-muted', place)}>
      <Avatar>{children}</Avatar>
    </div>
  )
}

function Question({ entries }: { entries: ChatEntry[] }) {
  const asker = entries[0].author
  if (!asker) return null
  return (
    <div className="group/turn relative flex w-full min-w-0 flex-row-reverse gap-2 text-sm" aria-label={asker.label} role="group">
      {/* 头像对齐最后一个气泡的底边，而不是下面那排按钮。 */}
      <Face bottom>
        <AvatarImage alt="" src={asker.photo} />
        <AvatarFallback className="text-xs">{asker.monogram}</AvatarFallback>
      </Face>
      <div className="flex w-full min-w-0 flex-col items-end gap-1 wrap-break-word">
        <div className="flex w-full min-w-0 flex-col items-end gap-3">
          {entries.map((e) => (
            <div
              className="w-fit max-w-[80%] min-w-0 space-y-2 overflow-hidden rounded-xl border border-transparent bg-muted px-3 py-2 text-sm leading-relaxed wrap-break-word"
              key={e.id}
            >
              {e.parts.map((p, n) => <PartView part={p} key={n} />)}
            </div>
          ))}
        </div>
        <div className="flex max-w-full min-w-0 items-center justify-end gap-0.5 ps-3 text-xs font-medium text-muted-foreground">
          <TurnTools time={entries[entries.length - 1].time}>
            <ToolButton icon={CopyIcon} label={translate(commonCopy, 'copy')} onPress={() => void copyEntries(entries)} />
          </TurnTools>
        </div>
      </div>
    </div>
  )
}

type ReplyEntry = Pick<ChatEntry, 'id' | 'parts' | 'time' | 'emoji'>

function Reply({ entries, typing, halted, onTyped }: { entries: ReplyEntry[]; typing: boolean; halted: boolean; onTyped?: () => void }) {
  const [liked, setLiked] = useState<boolean | null>(null)
  const tail = entries[entries.length - 1]
  // 点了赞的回答在气泡上挂一个 👍，和同事留下的表情放在一起。
  const emoji = Array.from(new Set((tail.emoji ?? []).concat(liked === true ? ['\u{1F44D}'] : [])))
  const label = (key: 'likeReply' | 'likeRemove' | 'dislikeReply' | 'dislikeRemove') => translate(componentsCopy, key)

  return (
    <div className="group/turn relative flex w-full min-w-0 gap-2 text-sm" aria-label={ASSISTANT_NAME} role="group">
      <Face>
        <AvatarFallback className="bg-primary/10 text-xs text-primary">
          <Glyph of={SparklesIcon} className="size-3.5" />
        </AvatarFallback>
      </Face>

      <div className="flex w-full min-w-0 flex-col gap-1 wrap-break-word">
        <div className="flex min-w-0 flex-col gap-5">
          {entries.map((e) => {
            const isTail = e === tail
            return (
              <ReplyBody key={e.id} parts={e.parts} typing={typing && isTail} halted={halted && isTail} onTyped={isTail ? onTyped : undefined}>
                {isTail && emoji.length > 0 && <EmojiBadge list={emoji} />}
              </ReplyBody>
            )
          })}
        </div>

        {!typing && (
          <div className={cn('flex max-w-full min-w-0 items-center gap-0.5 text-xs font-medium text-muted-foreground', emoji.length > 0 && 'mt-4')}>
            {halted && <span className="pe-1 text-xs text-muted-foreground">{translate(componentsCopy, 'stoppedByYou')}</span>}
            <TurnTools time={tail.time}>
              <ToolButton icon={CopyIcon} label={translate(commonCopy, 'copy')} onPress={() => void copyEntries(entries)} />
              <ToolButton
                icon={ThumbsUpIcon}
                label={label(liked === true ? 'likeRemove' : 'likeReply')}
                on={liked === true}
                onPress={() => setLiked((v) => (v === true ? null : true))}
              />
              <ToolButton
                icon={ThumbsDownIcon}
                label={label(liked === false ? 'dislikeRemove' : 'dislikeReply')}
                on={liked === false}
                onPress={() => setLiked((v) => (v === false ? null : false))}
              />
            </TurnTools>
          </div>
        )}
      </div>
    </div>
  )
}

/** 挂在回答左下角的表情。 */
function EmojiBadge({ list }: { list: string[] }) {
  return (
    <div
      className="absolute bottom-0 left-3 z-10 flex w-fit shrink-0 translate-y-3/4 items-center justify-center gap-1 rounded-full bg-muted px-1.5 py-0.5 text-sm ring-3 ring-card"
      aria-label={translate(componentsCopy, 'reactionsLabel', { list: list.join(', ') })}
      role="img"
    >
      {list.map((x, n) => <span key={n}>{x}</span>)}
    </div>
  )
}

/** 一条回答的正文。逐字出现由它自己管，只有正在到达的那条会动。 */
function ReplyBody({ parts, typing, halted, onTyped, children }: { parts: MessagePart[]; typing: boolean; halted: boolean; onTyped?: () => void; children?: ReactNode }) {
  const visible = useReveal(parts, typing, halted, onTyped)
  return (
    <div className="relative flex w-full max-w-full min-w-0 flex-col gap-1">
      {/* 不裁剪：回答卡的边线正好落在这一层的边上，裁了 1x 屏上下边框会变半透明。 */}
      <div className="w-fit max-w-full min-w-0 space-y-3 border border-transparent text-sm leading-relaxed wrap-break-word">
        {visible.map((v, n) => <PartView part={v.piece} caret={v.withCaret} growing={v.growing} key={n} />)}
      </div>
      {children}
    </div>
  )
}
