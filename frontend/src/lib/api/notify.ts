// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 对外通道（copilot_notify handler → KV `copilot_notify_config` + 投递 outbox
 * `copilot_notify_deliveries`）。函数名与类型照 Elastic 版 api.ts 的 notify* 一族。
 *
 * Elastic 版的 /api/notify/* 是七条 REST 路由；这里是一个 handler：GET = config +
 * deliveries（带 kind/status/limit 过滤），POST op=save_schedule / upsert_target /
 * delete_target / test_send / save_smtp / retry_delivery。
 *
 * 时间戳：KV 里存的是 epoch 秒，Elastic 版是 ISO 串 —— 这里转成 ISO，页面的 formatTs
 * 不用改。
 */
import { getJson, parseJson, postForm, readEntry } from './core'
import type { TicketsConfig } from './tickets'

export type NotifyChannel = 'feishu' | 'dingtalk' | 'wecom' | 'teams' | 'slack' | 'email' | 'webhook'

export interface NotifyTarget {
  id: string
  /** 老目标没有这个字段，后端读的时候按 feishu 兜底。 */
  channel: NotifyChannel
  name: string
  /** channel≠email 才有：webhook 的主机名，仅供辨认。 */
  webhook_host?: string
  /** channel≠email 才有：这条目标存没存过 webhook URL。 */
  webhook_set?: boolean
  /** channel=email 才有 */
  recipients?: string[]
  periods: string[]
  alert_severity_threshold: string
  enabled: boolean
  secret_set: boolean
  /** 密文在、这台解不开：要重填。Splunk 版密钥在 storage/passwords，跟着 etc 卷走，
      目前不会出现；字段留着让页面同一份。 */
  secret_stale?: boolean
  created_at?: string
  updated_at?: string
}

export interface NotifyTargetInput {
  id?: string
  channel: NotifyChannel
  name: string
  webhook_url?: string
  recipients?: string[]
  secret?: string
  clear_secret?: boolean
  periods: string[]
  alert_severity_threshold: string
  enabled: boolean
}

export interface NotifySmtp {
  host?: string
  port?: number
  security?: 'none' | 'starttls' | 'ssl'
  username?: string
  from_addr?: string
  from_name?: string
  /** 密码从不回传，只回传「设没设过」。 */
  password_set?: boolean
  password_stale?: boolean
}

export interface NotifySmtpInput {
  host: string
  port: number
  security: 'none' | 'starttls' | 'ssl'
  username?: string
  password?: string
  clear_password?: boolean
  from_addr: string
  from_name?: string
}

export interface NotifyConfig {
  schedule: { periods: string[]; hour: number; tz: string }
  alert_severity_threshold: string
  targets: NotifyTarget[]
  /** SMTP 是全局一份，不跟着目标走。 */
  smtp?: NotifySmtp
  /** 工单系统（ServiceNow / Jira），同样全局一份。 */
  tickets?: TicketsConfig
}

export interface NotifyDelivery {
  /** KV `_key` —— 重投按它定位。 */
  id: string
  /** 生产者，不是渠道。 */
  kind: 'report' | 'alert'
  channel?: NotifyChannel
  ref: string
  target_id: string
  target_name?: string
  status: 'queued' | 'sending' | 'sent' | 'failed' | 'dead'
  attempts: number
  last_error?: string
  updated_at?: string
  sent_at?: string
}

interface RawConfig {
  schedule?: { periods?: string[]; hour?: number; tz?: string }
  alert_severity_threshold?: string
  targets?: Array<Record<string, unknown>>
  smtp?: NotifySmtp
  tickets?: TicketsConfig
}

function iso(v: unknown): string | undefined {
  if (typeof v === 'number' && v > 0) return new Date(v * 1000).toISOString()
  if (typeof v === 'string' && v) return v
  return undefined
}

function toConfig(raw: RawConfig | null): NotifyConfig {
  const r = raw ?? {}
  return {
    schedule: {
      periods: r.schedule?.periods ?? [],
      hour: r.schedule?.hour ?? 9,
      tz: r.schedule?.tz ?? 'Asia/Shanghai',
    },
    alert_severity_threshold: r.alert_severity_threshold ?? 'high',
    targets: (r.targets ?? []).map((t) => ({
      ...(t as unknown as NotifyTarget),
      channel: ((t.channel as string) || 'feishu') as NotifyChannel,
      periods: (t.periods as string[]) ?? [],
      enabled: t.enabled !== false,
      secret_set: !!t.secret_set,
      created_at: iso(t.created_at),
      updated_at: iso(t.updated_at),
    })),
    smtp: r.smtp ?? {},
    tickets: r.tickets ?? {},
  }
}

function toDelivery(d: Record<string, unknown>): NotifyDelivery {
  return {
    id: String(d.id ?? d._key ?? ''),
    kind: (d.kind as NotifyDelivery['kind']) ?? 'alert',
    channel: (d.channel as NotifyChannel) ?? 'feishu',
    ref: String(d.ref ?? ''),
    target_id: String(d.target_id ?? ''),
    target_name: d.target_name ? String(d.target_name) : undefined,
    status: (d.status as NotifyDelivery['status']) ?? 'queued',
    attempts: Number(d.attempts ?? 0),
    last_error: d.last_error ? String(d.last_error) : undefined,
    updated_at: iso(d.updated_at),
    sent_at: iso(d.sent_at),
  }
}

async function configFrom(resp: Promise<unknown> | unknown): Promise<NotifyConfig> {
  const c = readEntry(await resp)
  return toConfig(parseJson<RawConfig>(c.config))
}

export async function notifyConfig(): Promise<NotifyConfig> {
  return configFrom(await getJson('copilot_notify', { limit: '1' }))
}

export function notifySaveSchedule(schedule: {
  periods: string[]
  hour: number
  tz?: string
  alert_severity_threshold?: string
}): Promise<NotifyConfig> {
  return configFrom(postForm('copilot_notify', { name: 'cfg', op: 'save_schedule', schedule: JSON.stringify(schedule) }))
}

export function notifyUpsertTarget(target: NotifyTargetInput): Promise<NotifyConfig> {
  return configFrom(postForm('copilot_notify', { name: 'cfg', op: 'upsert_target', target: JSON.stringify(target) }))
}

export async function notifyDeleteTarget(id: string): Promise<NotifyConfig> {
  await postForm('copilot_notify', { name: 'cfg', op: 'delete_target', id })
  return notifyConfig()
}

/* handler 发不出去会抛 channel_error；这里收成 Elastic 版的 {ok, error} 形状，页面按它画。 */
export async function notifyTestTarget(id: string): Promise<{ ok: boolean; error?: string }> {
  try {
    await postForm('copilot_notify', { name: 'cfg', op: 'test_send', id })
    return { ok: true }
  } catch (e) {
    return { ok: false, error: (e as Error).message }
  }
}

export function notifySaveSmtp(smtp: NotifySmtpInput): Promise<NotifyConfig> {
  return configFrom(postForm('copilot_notify', { name: 'cfg', op: 'save_smtp', smtp: JSON.stringify(smtp) }))
}

/* 重投一条投递。死信是它存在的理由 —— webhook 被撤销、SMTP 密码改了，修好
   之后那几条报告不该只能靠客户自己补。 */
export async function notifyRetryDelivery(id: string): Promise<{ ok: boolean }> {
  await postForm('copilot_notify', { name: 'cfg', op: 'retry_delivery', id })
  return { ok: true }
}

export async function notifyDeliveries(params?: {
  kind?: string
  status?: string
  limit?: number
}): Promise<{ deliveries: NotifyDelivery[] }> {
  const q: Record<string, string> = {}
  if (params?.kind) q.kind = params.kind
  if (params?.status) q.status = params.status
  if (params?.limit) q.limit = String(params.limit)
  const c = readEntry(await getJson('copilot_notify', q))
  const rows = parseJson<Array<Record<string, unknown>>>(c.deliveries) ?? []
  return { deliveries: rows.map(toDelivery) }
}
