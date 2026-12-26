// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { ReactNode } from 'react'

import { HintTip } from '@/components/hint-tip'
import {
  Frame,
  FrameDescription,
  FrameFooter,
  FrameHeader,
  FramePanel,
  FrameTitle,
} from '@/components/reui/frame'
import { cn } from '@/lib/utils'

/*
 * 一张卡装一列条目，条目之间用虚线隔开。知识库的文档和检索命中、态势页的排行都用它，
 * 所以每一行的内容都是插槽。
 */
export type EntityRow = {
  id: string
  /** 行首的图标或图标砖。 */
  icon?: ReactNode
  title: ReactNode
  /** 标题下的一行小字：id、片段数、时间之类。 */
  meta?: ReactNode
  /** 行尾：按钮、徽标。 */
  action?: ReactNode
  /** 整行下面的一块：标签、可展开的正文。 */
  body?: ReactNode
}

function Row({ row }: { row: EntityRow }) {
  return (
    <li className="py-3.5 first:pt-0 last:pb-0">
      <div className="flex items-start gap-2.5">
        {row.icon}
        <div className="min-w-0 flex-1 space-y-1">
          <div className="text-sm font-medium text-foreground">{row.title}</div>
          {row.meta && <div className="text-xs text-muted-foreground">{row.meta}</div>}
        </div>
        {row.action}
      </div>
      {row.body && <div className="mt-3">{row.body}</div>}
    </li>
  )
}

export function EntityList({
  title,
  description,
  hint,
  rows,
  footer,
  className,
}: {
  title?: ReactNode
  description?: ReactNode
  /** 标题旁的小问号。 */
  hint?: string
  rows: EntityRow[]
  footer?: ReactNode
  className?: string
}) {
  const hasHeader = Boolean(title || description || hint)
  return (
    <Frame dense className={cn('@container w-full', className)}>
      {hasHeader && (
        <FrameHeader className="gap-0.5">
          {title && (
            <FrameTitle className="flex items-center gap-1.5 text-balance">
              {title}
              {hint && <HintTip text={hint} />}
            </FrameTitle>
          )}
          {description && <FrameDescription className="text-xs text-pretty">{description}</FrameDescription>}
        </FrameHeader>
      )}
      <FramePanel className="flex flex-1 flex-col gap-2.5">
        <ul className="flex flex-col divide-y divide-dashed">
          {rows.map((r) => (
            <Row key={r.id} row={r} />
          ))}
        </ul>
      </FramePanel>
      {footer && <FrameFooter>{footer}</FrameFooter>}
    </Frame>
  )
}
