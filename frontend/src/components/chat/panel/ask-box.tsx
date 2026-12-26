// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useRef, useState, type FormEvent, type KeyboardEvent, type ReactNode } from 'react'
import { ArrowUp01Icon } from '@hugeicons/core-free-icons'

import { Frame, FrameHeader, FramePanel } from '@/components/reui/frame'
import { FieldLabel } from '@/components/ui/field'
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupTextarea } from '@/components/ui/input-group'
import { Kbd } from '@/components/ui/kbd'
import { translate } from '@/lib/i18n'
import { componentsCopy } from '@/locales/components'
import { Glyph, Tip } from './bits'

const FIELD_ID = 'copilot-composer'

export interface AskBoxProps {
  busy: boolean
  /** 范围带里的控件；不给就不画那一条。 */
  scope?: ReactNode
  placeholder?: string
  /** 外面要放进输入框、等人接着写的一句话。 */
  draft?: string
  /**
   * 草稿已经落进输入框。外面必须马上清掉：提问框在起始页和对话底部之间换位置
   * 时会重新挂载，草稿还留着的话，发出去之后又会被填回来，或者带进别的会话。
   */
  onDraftTaken: () => void
  onStop: () => void
  onAsk: (question: string) => void
}

/*
 * 提问框。上面一条浅色带放「问在什么范围上」（索引、时间范围），下面是会随
 * 文字长高的输入区。回答生成时照样能打字，只是发送键换成停止键。
 */
export function AskBox(props: AskBoxProps) {
  const { busy, scope, draft, onDraftTaken } = props
  const [value, setValue] = useState('')
  const box = useRef<HTMLTextAreaElement>(null)
  const trimmed = value.trim()
  const askLabel = translate(componentsCopy, 'askCopilot')

  useEffect(() => {
    if (draft === undefined) return
    // eslint-disable-next-line react-hooks/set-state-in-effect -- 外面给的草稿落进受控输入框
    setValue(draft)
    box.current?.focus()
    box.current?.setSelectionRange(draft.length, draft.length)
    onDraftTaken()
  }, [draft, onDraftTaken])

  const submit = () => {
    if (trimmed === '') return
    setValue('')
    props.onAsk(trimmed)
    // 点按钮会把焦点带走；输入框从不锁，光标直接回去。
    box.current?.focus()
  }

  // 回车发送，Shift+回车换行；输入法选词时的回车不能把话发出去。
  const keyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    const plainEnter = e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing
    if (!plainEnter) return
    e.preventDefault()
    submit()
  }

  const stopLabel = translate(componentsCopy, 'stopGenerating')
  const sendLabel = translate(componentsCopy, 'send')
  const primary = busy ? (
    <Tip tip={stopLabel} on={<InputGroupButton onClick={props.onStop} aria-label={stopLabel} size="icon-sm" variant="outline" />}>
      <span aria-hidden className="size-2.5 rounded-xs bg-foreground" />
    </Tip>
  ) : (
    <Tip
      tipClass="flex items-center gap-1.5"
      tip={<>{sendLabel}<Kbd>Enter</Kbd></>}
      on={<InputGroupButton disabled={trimmed === ''} aria-label={sendLabel} size="icon-sm" variant="default" type="submit" />}
    >
      <Glyph of={ArrowUp01Icon} />
    </Tip>
  )

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    submit()
  }

  const form = (
    <form className="relative" onSubmit={onSubmit}>
      <FieldLabel htmlFor={FIELD_ID} className="sr-only">{askLabel}</FieldLabel>
      {/* 焦点环关掉：方角的面板里套圆角的输入组，环会从上角漏出来。光标本身就说明了焦点。 */}
      <InputGroup className="border-0 bg-transparent shadow-none has-[[data-slot=input-group-control]:focus-visible]:border-transparent has-[[data-slot=input-group-control]:focus-visible]:ring-0">
        <InputGroupTextarea
          className="field-sizing-content min-h-16 max-h-48"
          id={FIELD_ID}
          ref={box}
          placeholder={props.placeholder ?? askLabel}
          value={value}
          onKeyDown={keyDown}
          onChange={(ev) => setValue(ev.currentTarget.value)}
        />
        <InputGroupAddon align="block-end" className="justify-end gap-1">
          {primary}
        </InputGroupAddon>
      </InputGroup>
    </form>
  )

  return (
    // 和对话列一样最宽 6xl；起始页里它在窄列中，自然跟着窄。
    // 范围带下面那块的上角是方的，否则圆角外会露出 frame 的底色，看着像边框断了。
    <Frame
      className="mx-auto w-full max-w-6xl dark:border-white/15 [&_[data-slot=frame-panel-header]+[data-slot=frame-panel]]:rounded-t-none"
      spacing="sm"
      dense
    >
      {scope && <FrameHeader className="flex-row flex-wrap items-center gap-1 bg-muted/50 py-1.5">{scope}</FrameHeader>}
      <FramePanel className="p-0">{form}</FramePanel>
    </Frame>
  )
}
