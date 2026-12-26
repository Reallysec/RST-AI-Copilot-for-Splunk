// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 工单系统（P2）：ServiceNow / Jira。配置跟 SMTP 一样是全局一份，存在
 * copilot_notify 的 config 里（token 在 storage/passwords，回传只有 token_set）；
 * 开单三处入口共用一个响应形状 {id, key, url, …}。
 */
import { getJson, parseJson, postForm, readEntry } from './core'
import { notifyConfig, type NotifyConfig } from './notify'
import { getLang } from '@/lib/i18n'

export type TicketProvider = 'servicenow' | 'jira'

export interface TicketsConfig {
  provider?: TicketProvider
  base_url?: string
  username?: string
  /** Jira 才有 */
  project_key?: string
  issue_type?: string
  /** ServiceNow 才有；默认 incident */
  table?: string
  token_set?: boolean
}

export interface TicketsConfigInput {
  provider: TicketProvider
  base_url: string
  username: string
  project_key?: string
  issue_type?: string
  table?: string
  token?: string
  clear_token?: boolean
}

export interface Ticket {
  _key?: string
  provider: TicketProvider
  kind: 'investigation' | 'report' | 'incident'
  ref: string
  title: string
  severity: string
  user?: string
  created_at?: number
  id: string
  key: string
  url: string
}

export async function ticketsSave(input: TicketsConfigInput): Promise<NotifyConfig> {
  await postForm('copilot_notify', { name: 'cfg', op: 'save_tickets', tickets: JSON.stringify(input) })
  return notifyConfig()
}

/** 连通性探测：Jira 回账号显示名，ServiceNow 回 ok。失败走 ApiError（ticket_auth_failed 等）。 */
export async function ticketsTest(): Promise<{ ok: boolean; detail: string }> {
  const c = readEntry(await postForm('copilot_notify', { name: 'cfg', op: 'tickets_test' }))
  return { ok: c.ok === 'true' || c.ok === true, detail: String(c.detail ?? '') }
}

function parseTicket(c: Record<string, unknown>): Ticket {
  const t = parseJson<Ticket>(c.ticket)
  if (!t) throw new Error('empty ticket response')
  return t
}

/** 通用入口：调用方已有 markdown（运营报告、事件报告）。 */
export async function createTicket(req: {
  kind: Ticket['kind']
  title: string
  markdown: string
  severity?: string
  ref?: string
  links?: Record<string, string>
}): Promise<Ticket> {
  return parseTicket(readEntry(await postForm('copilot_incident', {
    name: 'ticket',
    op: 'create_ticket',
    title: req.title,
    markdown: req.markdown,
    severity: req.severity ?? 'medium',
    ref: req.ref ?? '',
    links: JSON.stringify(req.links ?? {}),
  })))
}

/** 调查对话框入口：服务端用 copilot_incident 渲染报告正文，前端不用先生成。 */
export async function investigateCreateTicket(req: {
  investigation: Record<string, unknown>
  alert?: Record<string, unknown>
  ref?: string
  links?: Record<string, string>
}): Promise<Ticket> {
  return parseTicket(readEntry(await postForm('copilot_investigate', {
    name: 'ticket',
    op: 'create_ticket',
    investigation: JSON.stringify(req.investigation),
    lang: getLang(),
    alert: JSON.stringify(req.alert ?? {}),
    ref: req.ref ?? '',
    links: JSON.stringify(req.links ?? {}),
  })))
}

/** 这条调查 / 报告已开过的工单（按 ref）。 */
export async function ticketsFor(ref: string): Promise<Ticket[]> {
  if (!ref) return []
  const c = readEntry(await getJson('copilot_notify', { ref, limit: '1' }))
  return parseJson<Ticket[]>(c.tickets) ?? []
}

/** 调查 / 报告的稳定 ref：同一份内容开单两次会挂到同一条上。 */
export function ticketRef(kind: string, parts: Array<string | undefined | null>): string {
  const s = parts.map((p) => p ?? '').join('|')
  let h = 0
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0
  return `${kind}-${h.toString(16)}`
}
