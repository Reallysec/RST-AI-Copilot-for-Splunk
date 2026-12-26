// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useState, type ReactNode } from 'react'
import { PlusIcon } from '@hugeicons/core-free-icons'

import { Badge } from '@/components/reui/badge'
import { Button } from '@/components/ui/button'
import { TooltipProvider } from '@/components/ui/tooltip'
import { translate } from '@/lib/i18n'
import { componentsCopy } from '@/locales/components'
import { AskBox } from './ask-box'
import { Glyph, Tip } from './bits'
import { StartView } from './start-view'
import { ThreadMenu } from './thread-menu'
import { Transcript, type TranscriptProps } from './transcript'
import type { ChatLog, StarterTab, ThreadItem } from './types'

export { CustomPartProvider } from './message-parts'

export interface ChatPanelProps {
  log: ChatLog
  /** 当前会话的名字。 */
  title: string
  busy: boolean
  /** 进行中这一步在做什么：写在会话菜单里那一行下面，也念给读屏。 */
  step: string
  threads: ThreadItem[]
  currentThreadId: string
  /** 起始页的标题、标题上方的产品部件、示例问题。 */
  heading: string
  overview?: ReactNode
  starters: StarterTab[]
  /** 提问框上方范围带里的控件。 */
  scope?: ReactNode
  placeholder?: string
  onAsk: (question: string) => void
  onStop: () => void
  onNewThread: () => void
  onOpenThread: (id: string) => void
  /** 起始页「最近的会话」每行的删除；不给就不画。 */
  onDeleteThread?: (id: string) => void
  /** 逐字出现相关，页面不用时可以不传。 */
  typing?: Pick<TranscriptProps, 'typingId' | 'halted' | 'haltedIds' | 'onTyped'>
}

/*
 * 智能查询的聊天面：头部的会话菜单、一问一答、提问框。状态全在 ChatPage
 * （它才知道回答什么时候还在来），这里只负责摆放。
 *
 * 还没提问时整块换成起始页，提问框挂在标题正下方；问出第一句后提问框移到记录
 * 底部，跟着对话走。两处是同一个元素，只是挂的位置不同。
 */
export function ChatPanel(props: ChatPanelProps) {
  const { log, busy, threads, onNewThread, onOpenThread } = props
  const blank = log.entries.length === 0 && log.inFlight === undefined
  // 示例卡的「自己写一句」放进提问框的话；提问框收下后立刻清掉。
  const [draft, setDraft] = useState<string>()
  const dropDraft = useCallback(() => setDraft(undefined), [])
  const plusLabel = translate(componentsCopy, 'newThreadAria')

  const askBox = (
    <AskBox
      onStop={props.onStop}
      onAsk={props.onAsk}
      onDraftTaken={dropDraft}
      draft={draft}
      placeholder={props.placeholder}
      scope={props.scope}
      busy={busy}
    />
  )

  const body = blank ? (
    <div className="flex min-h-0 flex-1 flex-col">
      <StartView
        heading={props.heading}
        overview={props.overview}
        askBox={askBox}
        tabs={props.starters}
        threads={threads}
        onAsk={props.onAsk}
        onDraft={setDraft}
        onOpenThread={onOpenThread}
        onDeleteThread={props.onDeleteThread}
      />
    </div>
  ) : (
    <>
      <Transcript log={log} title={props.title} busy={busy} step={props.step} {...props.typing} />
      <div className="shrink-0 px-3 pb-4 sm:px-4">{askBox}</div>
    </>
  )

  return (
    // 面板里所有的提示气泡都要这个祖先才能打开。
    <TooltipProvider>
      <div className="flex min-h-full w-full flex-1 flex-col bg-background text-foreground">
        {/* 头部浮在记录上方，下面滚过去的内容被模糊，底边再渐隐一段。 */}
        <header className="sticky top-(--header-height) z-10 flex h-14 shrink-0 items-center gap-2 bg-background/70 px-3 backdrop-blur-md supports-backdrop-filter:bg-background/60 after:pointer-events-none after:absolute after:inset-x-0 after:top-full after:h-6 after:bg-gradient-to-b after:from-background after:to-transparent sm:px-4">
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <ThreadMenu
              title={props.title}
              threads={threads}
              currentId={props.currentThreadId}
              busy={busy}
              step={props.step}
              onOpen={onOpenThread}
              onNew={onNewThread}
            />
            {/* md 以下这个状态写在记录顶上，那里有地方。 */}
            {busy && (
              <Badge className="shrink-0 max-md:hidden" size="sm" variant="primary-light">
                {translate(componentsCopy, 'inProgress')}
              </Badge>
            )}
          </div>
          <Tip tip={plusLabel} on={<Button onClick={onNewThread} aria-label={plusLabel} size="icon-sm" variant="ghost" />}>
            <Glyph of={PlusIcon} />
          </Tip>
        </header>
        <main className="flex min-h-0 flex-1 flex-col">{body}</main>
      </div>
    </TooltipProvider>
  )
}
