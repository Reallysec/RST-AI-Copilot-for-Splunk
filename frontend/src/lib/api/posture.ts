// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 安全态势 KPI 里不属于告警的三格：基线不合规 / 平台异常 / 已归档分析。
 * Elastic 版直接调各页的 api（baselineSummary / platformCheckup / analysisList）；
 * 这里那几页还没迁，先按本仓 handler 的形状各读一个数。平台健康已接 platformCheckup；
 * 等基线 / 分析记录两棒落地，usePostureSummary 改回调它们的 api，这个文件删掉。
 */
import { asNum, getJson, parseJson, readEntry } from './core'
import { platformCheckup } from './platform'

/** null = 一轮巡检都没跑过。 */
export async function postureBaselineFail(): Promise<{ fail: number | null; score: number | null }> {
  const c = readEntry(await getJson('copilot_baseline', { op: 'overview' }))
  const run = parseJson<{ fail?: number; score?: number; run_id?: string }>(c.latest_run)
  if (!run || !run.run_id) return { fail: null, score: null }
  return { fail: asNum(run.fail), score: run.score == null ? null : asNum(run.score) }
}

/** 平台健康体检里「需处理」的项数（fail + warn），与平台健康页 KPI 同口径。 */
export async function posturePlatformBad(): Promise<number> {
  const r = await platformCheckup()
  return asNum(r.counts.fail) + asNum(r.counts.warn)
}

export async function postureAnalysesTotal(): Promise<number> {
  const c = readEntry(await getJson('copilot_analysis', { limit: '1' }))
  return asNum(c.total)
}
