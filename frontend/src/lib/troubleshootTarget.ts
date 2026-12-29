// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { TroubleshootTarget } from '@/lib/api'

/** 体检明细里哪几行能直接去排查：被跳过的定时搜索、断流的 sourcetype。 */
export function checkRowTarget(checkId: string, key: string, row: Record<string, unknown>): TroubleshootTarget | null {
  if (checkId === 'scheduler_skipped' && key === 'top_skipped' && row.savedsearch)
    return { flow: 'alert', savedsearch: String(row.savedsearch) }
  if (checkId === 'ingest_freshness' && key === 'sourcetypes' && row.sourcetype && (row.verdict === 'warn' || row.verdict === 'fail'))
    return { flow: 'data', sourcetype: String(row.sourcetype) }
  return null
}
