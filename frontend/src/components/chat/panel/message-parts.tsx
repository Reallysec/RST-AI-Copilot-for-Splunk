// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { createContext, memo, useContext, type ReactNode } from 'react'
import { Download01Icon, FileTextIcon } from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import {
  CodeBlock,
  CodeBlockContent,
  CodeBlockCopyButton,
  CodeBlockDownloadButton,
  CodeBlockHeader,
  CodeBlockTitle,
  type CodeBlockFoldRegion,
} from '@/components/reui/code-block/code-block'
import { Button } from '@/components/ui/button'
import { ScrollArea, ScrollBar } from '@/components/ui/scroll-area'
import { translate } from '@/lib/i18n'
import { commonCopy } from '@/locales/common'
import { componentsCopy } from '@/locales/components'
import { Glyph, Tip } from './bits'
import type { MessagePart } from './types'

/*
 * 面板只认识通用的几种块（文字、代码、图片、文件）。`result` 是这个产品自己的
 * 东西，由页面通过 CustomPartProvider 告诉面板怎么画。
 *
 * 页面给的必须是一个元素，不能在这里把整棵树算好：下面的 PartView 按内容记忆，
 * 而 `result` 块的内容（turn id）不变、它背后的那一轮一直在变。元素会随页面的
 * 状态重渲，算好的树会停在第一次画的样子。
 */
type DrawCustom = (part: MessagePart) => ReactNode

const CustomDraw = createContext<DrawCustom | null>(null)

export function CustomPartProvider({ render, children }: { render: DrawCustom; children: ReactNode }) {
  return <CustomDraw value={render}>{children}</CustomDraw>
}

/** 用来比较两块画出来是否一样的那个值。打字时每一拍都给出新对象，按引用比较永远不命中。 */
function fingerprint(p: MessagePart): string {
  switch (p.kind) {
    case 'text':
      return 't:' + p.text
    case 'code':
      return 'c:' + p.source
    case 'image':
      return 'i:' + p.url
    case 'file':
      return 'f:' + p.label
    case 'result':
      return 'r:' + p.turnId
  }
}

interface PartViewProps {
  part: MessagePart
  caret?: boolean
  growing?: boolean
}

function PartViewImpl({ part, caret = false, growing = false }: PartViewProps) {
  const custom = useContext(CustomDraw)
  if (part.kind === 'result') return custom?.(part) ?? null
  if (part.kind === 'text') return <Prose text={part.text} caret={caret} />
  if (part.kind === 'code') return <CodeSnippet source={part.source} lang={part.lang} title={part.title} growing={growing} />
  if (part.kind === 'image') return <ImageCard url={part.url} caption={part.caption} alt={part.alt} />
  return <FileCard label={part.label} detail={part.detail} />
}

export const PartView = memo(
  PartViewImpl,
  (a, b) => a.caret === b.caret && a.growing === b.growing && fingerprint(a.part) === fingerprint(b.part),
)

/**
 * 文字按反引号切开，奇数段是行内代码。不去配对：打字途中右边的反引号还没到，
 * 单个反引号也不能当成字显示出来。
 */
function Prose({ text, caret }: { text: string; caret: boolean }) {
  const pieces = text.split('`')
  return (
    <div className="whitespace-pre-wrap">
      {pieces.map((piece, n) =>
        n % 2 === 0 ? piece : <code key={n} className="rounded-sm bg-muted px-1 py-0.5 font-mono text-[0.85em]">{piece}</code>,
      )}
      {/* 光标放在段落里面，跟在最后一个字后面，不会自己占一行。 */}
      {caret ? <span aria-hidden className="ms-0.5 inline-block h-[1em] w-0.5 translate-y-0.5 bg-foreground" /> : null}
    </div>
  )
}

/** 打字途中不折叠：折叠区的结尾会随着代码变长，中途折了会吞掉后面所有行。 */
const NO_FOLDS: CodeBlockFoldRegion[] = []

const copyNames = () => ({ copy: translate(commonCopy, 'copy'), copied: translate(commonCopy, 'copied') })

/** 有标题的代码段当成一个文件：可以下载、可以复制。 */
function TitledActions(props: { title: string }) {
  const { title } = props
  const downloadLabel = translate(componentsCopy, 'downloadFile')
  // 提示套在外层 span 上：直接 render 成按钮会盖掉按钮自己的 onClick。
  const wrap = <span className="inline-flex" />
  return (
    <CodeBlockHeader>
      <CodeBlockTitle>{title}</CodeBlockTitle>
      <div className="ms-auto flex items-center gap-1">
        <Tip on={wrap} tip={downloadLabel}>
          <CodeBlockDownloadButton
            label={downloadLabel}
            filename={title.includes('.') ? title : undefined}
            onDownload={(file) => toast(translate(componentsCopy, 'downloadingName', { name: file }))}
          />
        </Tip>
        <Tip on={wrap} tip={translate(commonCopy, 'copy')}>
          <CodeBlockCopyButton labels={copyNames()} />
        </Tip>
      </div>
    </CodeBlockHeader>
  )
}

function CodeSnippet({ source, lang, title, growing }: { source: string; lang: string; title?: string; growing: boolean }) {
  return (
    <CodeBlock
      className="w-full min-w-0"
      code={source}
      language={lang}
      streaming={growing}
      foldRegions={growing ? NO_FOLDS : undefined}
      foldable
      showLineNumbers
    >
      {title ? (
        <TitledActions title={title} />
      ) : (
        // 没有标题栏时复制键浮在代码上，自己带一块底色。
        <CodeBlockCopyButton className="bg-card hover:bg-muted" size="icon-sm" variant="outline" labels={copyNames()} />
      )}
      <CodeScroll />
    </CodeBlock>
  )
}

/** 最多 16 行高，按代码块自己的行高算，超出的部分在行与行之间截断。 */
function CodeScroll() {
  const sideways = <ScrollBar orientation="horizontal" />
  return (
    <ScrollArea className="rounded-(--code-block-radius) **:data-[slot=scroll-area-viewport]:max-h-[calc(var(--code-block-padding)+16*var(--code-block-line-height))] [&>[data-slot=scroll-area-viewport]>div]:block!">
      <CodeBlockContent />
      {sideways}
    </ScrollArea>
  )
}

const CARD = 'flex w-full max-w-xs min-w-0 rounded-xl border bg-card text-card-foreground'

function ImageCard({ url, caption, alt }: { url: string; caption: string; alt?: string }) {
  return (
    <figure className={`${CARD} flex-col gap-2 p-2`}>
      <img className="aspect-square w-full rounded-lg bg-muted object-cover" src={url} alt={alt ?? ''} />
      <figcaption className="truncate px-1 text-sm leading-tight font-medium">{caption}</figcaption>
    </figure>
  )
}

function FileCard({ label, detail }: { label: string; detail: string }) {
  const notify = () => toast(translate(componentsCopy, 'downloadingName', { name: label }))
  return (
    <div className={`${CARD} items-center gap-2 p-2 text-sm`}>
      <Glyph of={FileTextIcon} className="box-content size-4 shrink-0 rounded-lg bg-muted p-3" />
      <div className="min-w-0 flex-1 leading-tight">
        <span className="block truncate font-medium">{label}</span>
        <span className="mt-0.5 block truncate text-xs text-muted-foreground">{detail}</span>
      </div>
      <Button onClick={notify} aria-label={translate(componentsCopy, 'downloadName', { name: label })} type="button" size="icon-sm" variant="secondary">
        <Glyph of={Download01Icon} />
      </Button>
    </div>
  )
}
