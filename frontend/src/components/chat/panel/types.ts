// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { ReactNode } from 'react'

/*
 * 智能查询聊天面的数据形状。面板只负责画，内容全部由 ChatPage 按这些类型传进来：
 * 会话列表来自 /api/conversations，一问一答来自查询引擎里的 turns。
 */

/** 回答这一侧在读屏里的名字。 */
export const ASSISTANT_NAME = 'Copilot'

/** 还没发出第一句的新会话用这个 id。 */
export const NEW_THREAD_ID = 'th_new'

/** 提问的人。多数部署没有头像图，只画 monogram。 */
export interface Asker {
  label: string
  monogram: string
  photo?: string
}

/**
 * 一条消息里的一块内容。`result` 只带 turn id：那一轮的状态归查询引擎管，
 * 排序、改条数、重跑都会改它，渲染时再去取最新的，见 CustomPartProvider。
 * 其余几种是面板自己会画的。
 */
export type MessagePart =
  | { kind: 'text'; text: string }
  | { kind: 'result'; turnId: string }
  | { kind: 'code'; source: string; lang: string; title?: string }
  | { kind: 'file'; label: string; detail: string }
  | { kind: 'image'; url: string; caption: string; alt?: string }

export interface ChatEntry {
  id: string
  role: 'user' | 'assistant'
  parts: MessagePart[]
  /** 消息下方的时间，可以为空串。 */
  time: string
  /** 只有提问一侧有。 */
  author?: Asker
  /** 已经挂在这条回答上的表情。 */
  emoji?: string[]
}

/** 还在生成的那条回答。 */
export interface InFlight {
  parts: MessagePart[]
  time: string
  /** 这一刻在做什么，念给读屏听。 */
  step: string
  /** 正常结束时补在最后一段文字后面；被停止时不补。 */
  ending?: string
}

export interface ChatLog {
  entries: ChatEntry[]
  inFlight?: InFlight
  /** 记录跨天时，最上方的日期分隔。 */
  day?: string
  /** 早先的上下文被压缩时的说明。 */
  compactedNote?: string
}

/** 会话菜单和起始页「最近的会话」里的一行。 */
export interface ThreadItem {
  id: string
  title: string
  /** 相对时间，例如「3 分钟前」。 */
  when: string
  bucket: 'today' | 'earlier'
  pinned?: boolean
  /** 行上的小标签，例如「上次失败」「4 轮」。 */
  tag?: string
}

/** 示例卡展开后列出的一种具体问法。 */
export interface StarterAngle {
  label: string
  /** 点了真正发出去的问句。 */
  text: string
  /** 这一问会查哪类数据，给人看的。 */
  scope?: string
}

/** 起始页上的一张示例卡。 */
export interface StarterCard {
  /** 卡上的大字：人会怎么问。 */
  label: string
  /** 卡上的小字：它实际去查什么。 */
  hint?: string
  /** 没有 angles 时，点卡直接发这一句。 */
  text: string
  /** 有就不直接发，展开让人挑一种问法或自己写。 */
  angles?: StarterAngle[]
  /** 让 AI 再想几个角度：逐条回调，全部给完才 resolve。没有就不画那一行。 */
  suggest?: (known: string[], push: (text: string) => void) => Promise<void>
}

/** 示例卡的一栏，例如「我的常用」「试试」。 */
export interface StarterTab {
  key: string
  title: string
  icon?: ReactNode
  cards: StarterCard[]
}
