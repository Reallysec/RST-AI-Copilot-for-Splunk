// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 事件报告（copilot_incident）+ 报告转飞书（copilot_reports op=to_feishu）。
 * 名字与返回形状照 Elastic 版 api.ts 的 reportIncident / reportToFeishu，供实时告警页的
 * 调查对话框调用。Elastic 版的 req 里 index / alert_id / window_minutes 那些是 ES 侧
 * 取证参数，Splunk 版的报告只吃 alert + investigation。
 */
import { postForm, readEntry } from './core'
import { getLang } from '@/lib/i18n'

export interface IncidentReport {
  title: string
  generated_at: string
  markdown: string
  exec_summary: string
}

export async function reportIncident(req: {
  alert?: Record<string, unknown>
  investigation: Record<string, unknown>
  /** 是否让 LLM 写高管摘要（多一次模型调用）。默认 true。 */
  want_exec?: boolean
}): Promise<IncidentReport> {
  const c = readEntry(
    await postForm('copilot_incident', {
      name: 'incident',
      alert: JSON.stringify(req.alert ?? {}),
      investigation: JSON.stringify(req.investigation),
      want_exec: req.want_exec === false ? 'false' : 'true',
      // report text, its exec summary and the Feishu card follow the UI language
      lang: getLang(),
    }),
  )
  return {
    title: String(c.title ?? ''),
    generated_at: new Date().toISOString(),
    markdown: String(c.markdown ?? ''),
    exec_summary: String(c.exec_summary ?? ''),
  }
}

/** Splunk 版没有飞书云文档，doc_url 恒为 null；卡片推到已配置的对外通道。 */
export async function reportToFeishu(req: {
  title: string
  markdown: string
  severity?: string
}): Promise<{ doc_url: string | null; dispatched: number; errors: string[] }> {
  const c = readEntry(
    await postForm('copilot_reports', {
      name: 'reports',
      op: 'to_feishu',
      title: req.title,
      markdown: req.markdown,
      severity: req.severity ?? 'medium',
      lang: getLang(),
    }),
  )
  const r = c.result
  const parsed = typeof r === 'string' ? (JSON.parse(r) as { doc_url: string | null; dispatched: number; errors: string[] }) : null
  return parsed ?? { doc_url: null, dispatched: 0, errors: [] }
}
