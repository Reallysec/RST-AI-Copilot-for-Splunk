// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { ReactElement, ReactNode } from 'react'
import { HugeiconsIcon, type IconSvgElement } from '@hugeicons/react'

import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'

/** 面板里所有图标都是 2px 线宽、对读屏隐藏。 */
export function Glyph({ of, className, inlineEnd }: { of: IconSvgElement; className?: string; inlineEnd?: boolean }) {
  return (
    <HugeiconsIcon
      icon={of}
      strokeWidth={2}
      aria-hidden
      className={className}
      data-icon={inlineEnd ? 'inline-end' : undefined}
    />
  )
}

/**
 * 带提示气泡的控件。`on` 是触发元素本身（按钮），提示文字放在 `tip`。
 * 面板外层已经有 TooltipProvider。
 */
interface TipProps {
  children: ReactNode
  on: ReactElement
  tip: ReactNode
  tipClass?: string
}

export function Tip(props: TipProps) {
  const content = <TooltipContent className={props.tipClass}>{props.tip}</TooltipContent>
  return (
    <Tooltip>
      <TooltipTrigger render={props.on}>{props.children}</TooltipTrigger>
      {content}
    </Tooltip>
  )
}
