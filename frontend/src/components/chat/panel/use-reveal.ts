// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useRef, useState } from 'react'
import type { MessagePart } from './types'

/*
 * 回答逐字出现。整条回答按「单位」计量：文字一个字符一个单位，代码两个字符一个
 * 单位（代码本来就该来得快一些），图片和文件没有字可打，各占一小段停顿。每一拍
 * 往前推同样多的单位，块与块之间再空几拍，让它们一块一块落下来。
 *
 * 一拍 50ms 而不是一帧：每一拍都会让页面变高、触发一次跟随滚动和重排，拍子太密
 * 主线程就忙不过来，打字反而跟不上自己的节奏。
 */
const BEAT_MS = 50
const PAUSE_BEATS = 3
const ATTACHMENT_BEATS = 8
const CODE_CHARS_PER_UNIT = 2
/** 一段代码最多分这么多次长出来，不管它多长。 */
const CODE_STEPS = 24
/** 正常阅读速度下一拍多少单位，以及整条回答最少、最多打多少拍（约 1.5s 到 5.4s）。 */
const UNITS_PER_BEAT = 27
const FEWEST_BEATS = 29
const MOST_BEATS = 108

export interface Revealed {
  piece: MessagePart
  /** 正在打的那段文字后面跟一根光标。 */
  withCaret?: boolean
  /** 正在长的代码交给代码块自己的流式样式。 */
  growing?: boolean
}

/** 打字要花的单位；图片、文件、结果卡返回 null（它们按停顿计）。 */
function typingCost(p: MessagePart): number | null {
  if (p.kind === 'text') return p.text.length
  if (p.kind === 'code') return Math.ceil(p.source.length / CODE_CHARS_PER_UNIT)
  return null
}

interface Plan {
  /** 每一拍前进多少单位。 */
  step: number
  /** 每块开始的位置和长度。 */
  spans: { from: number; size: number }[]
  end: number
}

/** 整条回答共用一个速度：长回答花的时间更长，但有上下限。 */
function plan(parts: MessagePart[]): Plan {
  const typed = parts.reduce((n, p) => n + (typingCost(p) ?? 0), 0)
  const beats = Math.min(MOST_BEATS, Math.max(FEWEST_BEATS, Math.round(typed / UNITS_PER_BEAT)))
  const step = Math.max(2, Math.ceil(typed / beats))
  const spans: Plan['spans'] = []
  let cursor = 0
  for (const p of parts) {
    const size = typingCost(p) ?? step * ATTACHMENT_BEATS
    spans.push({ from: cursor, size })
    cursor += size + step * PAUSE_BEATS
  }
  const end = spans.length ? spans[spans.length - 1].from + spans[spans.length - 1].size : 0
  return { step, spans, end }
}

/** 代码按行组长出来，同一组内源码不变，高亮就不用每拍重算。第一组到来之前先逐字打第一行。 */
function growCode(source: string, units: number): string {
  const chars = units * CODE_CHARS_PER_UNIT
  const lines = source.split('\n')
  const perStep = Math.max(1, Math.ceil(lines.length / CODE_STEPS))
  const reachedLines = Math.floor((chars / source.length) * lines.length)
  const shownLines = reachedLines - (reachedLines % perStep)
  return shownLines > 0 ? lines.slice(0, shownLines).join('\n') + '\n' : source.slice(0, chars)
}

/** 走到第 `at` 个单位时，屏上该有哪些块、各露出多少。 */
export function cutAt(parts: MessagePart[], at: number, { spans }: Plan): Revealed[] {
  const visible: Revealed[] = []
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]
    const into = at - spans[i].from
    if (into <= 0) break
    if (into < spans[i].size) {
      // 这一块只露出一部分，后面的块还没轮到。
      if (p.kind === 'text') visible.push({ piece: { ...p, text: p.text.slice(0, into) }, withCaret: true })
      else if (p.kind === 'code') visible.push({ piece: { ...p, source: growCode(p.source, into) }, growing: true })
      else visible.push({ piece: p })
      return visible
    }
    visible.push({ piece: p })
  }
  // 停在两块之间：光标留在最后一段文字上，读起来还在写；全部出完就不要光标。
  const last = visible[visible.length - 1]
  if (last && visible.length < parts.length && last.piece.kind === 'text') last.withCaret = true
  return visible
}

/**
 * `typing` 时从头打到尾，打完调一次 onFinish。`halted`（用户按了停止）时停在
 * 当前位置不再前进，也不把剩下的补出来。不在打字的回答直接整条显示；系统设置了
 * 减少动态效果时也是。
 */
export function useReveal(parts: MessagePart[], typing: boolean, halted: boolean, onFinish?: () => void): Revealed[] {
  const p = plan(parts)
  const { step, end } = p
  const [at, setAt] = useState(() => (typing ? step : end))
  const finish = useRef(onFinish)
  useEffect(() => {
    finish.current = onFinish
  })

  useEffect(() => {
    if (halted) return
    const skip = !typing || window.matchMedia('(prefers-reduced-motion: reduce)').matches
    // eslint-disable-next-line react-hooks/set-state-in-effect -- 起点随回答内容重置
    setAt(skip ? end : step)
    if (skip) return
    const timer = window.setInterval(() => setAt((n) => Math.min(end, n + step)), BEAT_MS)
    return () => window.clearInterval(timer)
  }, [typing, halted, step, end])

  useEffect(() => {
    if (typing && !halted && at >= end) finish.current?.()
  }, [typing, halted, at, end])

  return cutAt(parts, at, p)
}
