// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { createFileRoute } from '@tanstack/react-router'

import { TriagePage } from '@/pages/TriagePage'
import { parseTriageSearch } from '@/pages/triageRun'

/* `?run=<id>`：告警页「去批量分诊」带上自动分诊的 run id，页面据此预载那批告警。
   `?archive=<id>`：分析记录里的分诊记录「在批量分诊中打开」。两个都带时只认 run。 */
export const Route = createFileRoute('/_app/triage')({
  validateSearch: parseTriageSearch,
  component: () => <TriagePage />,
})
