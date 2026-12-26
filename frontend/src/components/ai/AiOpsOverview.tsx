// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { HugeiconsIcon } from '@hugeicons/react'
import {
  AiBrain01Icon, AlertCircleIcon, Loading03Icon,
} from '@hugeicons/core-free-icons'

import { Badge } from '@/components/reui/badge'
import {
  Frame, FrameHeader, FramePanel, FrameTitle,
} from '@/components/reui/frame'
import { useT, uiLocale } from '@/lib/i18n'
import type { Provider, useAiOpsData } from '@/components/ai/use-ai-ops-data'
import { aiSettingsCopy } from '@/locales/aiSettings'
import { toMs } from '@/lib/history'

/*
 * AI 运维概览：两张指标卡（可用率、失败数）。数据来自本产品自己的两个接口：
 *   `/api/llm/providers`  每个 provider 的 total_calls / total_failures /
 *                         consec_failures / last_ok_at / last_fail_at / last_error
 *   `/api/audit`          过去 24 小时的调用直方图、失败数、p50/p95 耗时
 *
 * 审计事件里没有 token 用量（流式响应的 usage 拿到了但没落审计索引），所以页面上画的是
 * 「调用活动」而不是 token。要画 token，得先给 `backend/audit.py` 的事件加 usage 字段，
 * 而且只对加完之后的数据生效。
 *
 * 「故障转移链路」画的是当前这条链路的状态（按路由顺序：主 → 备 → 备），不是历史事件：
 * 本产品没有记录「A 挂了转到 B」的事件，只有每个 provider 身上的累计计数和最后一次错误。
 */

export function AiOpsOverview({ data }: { data: ReturnType<typeof useAiOpsData> }) {
  const t = useT(aiSettingsCopy)
  const { providers } = data

  if (!providers) {
    return (
      <div className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
        <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
        {t('ovLoading')}
      </div>
    )
  }

  const enabled = providers.filter((p) => p.enabled)
  const calls = enabled.reduce((n, p) => n + (p.total_calls ?? 0), 0)
  const fails = enabled.reduce((n, p) => n + (p.total_failures ?? 0), 0)
  // 一次都没调用过时不写「100%」—— 那是「还没试过」，不是「全都成功」。
  const okRate = calls > 0 ? ((calls - fails) / calls) * 100 : null
  const failing = enabled.filter((p) => (p.consec_failures ?? 0) >= 1)

  return (
    <div className="flex w-full flex-col gap-5">
      {/* 指标卡之间 gap-6，比区块之间的 gap-5 大一档。容器查询靠
          页根那层 `@container`，这里不再套一层。 */}
      <div className="grid auto-rows-fr items-stretch gap-6 @4xl:grid-cols-2">
        <MetricCard
          title={t('ovAvailability')}
          icon={<HugeiconsIcon icon={AiBrain01Icon} strokeWidth={2} aria-hidden="true" />}
          value={okRate == null ? '—' : okRate.toFixed(2)}
          valueFaint={okRate == null ? '' : '%'}
          badge={
            okRate == null
              ? { label: t('ovNoCallsYet'), variant: 'secondary' as const }
              : failing.length > 0
                ? { label: t('ovFailingN', { n: failing.length }), variant: 'destructive-light' as const }
                : { label: t('ovAllOk'), variant: 'success-light' as const }
          }
          /* provider 的计数器随网关重启清零，下面「调用活动」读的是审计索引、
             跨重启。两张卡一个说「还没调用」一个说 291 次，看着像打架 —— 把口径
             写在描述里。调用量 / p95 只在「调用活动」里出现，故障转移链只在它自己的卡里。 */
          description={t('ovEnabledOf', { enabled: enabled.length, total: providers.length })}
        />

        <MetricCard
          title={t('ovTotalFailures')}
          icon={<HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} aria-hidden="true" />}
          value={fails.toLocaleString(uiLocale())}
          valueFaint={calls > 0 ? ` / ${calls.toLocaleString(uiLocale())}` : ''}
          description={t('ovTotalDesc')}
          comparisonLabel={t('ovLastFailure')}
          comparisonValue={latestFailure(providers) ?? t('ovNoRecord')}
        />
      </div>

      {/* 故障转移链和调用活动折线在 AiSettingsPage 里紧跟这一排（第二行）；
          它们读的是同一份 useAiOpsData。 */}
    </div>
  )
}

/* ---------------- 指标卡 ---------------- */

type CardBadge = { label: string; variant: 'secondary' | 'success-light' | 'warning-light' | 'destructive-light' }

/** 和全站 KPI 卡同一种外观，多了数字后的淡色尾巴、徽标和一行「上次……」。 */
function MetricCard(p: {
  title: string
  icon: React.ReactNode
  value: string
  /** 数字后面淡色的部分，如「%」「 / 291」。 */
  valueFaint: string
  badge?: CardBadge
  description: string
  comparisonLabel?: string
  comparisonValue?: string
}) {
  return (
    <Frame dense className="h-full min-w-0">
      {/* 卡头必须能换行：标题是唯一能伸缩的一项，不换行窄屏下会被压扁。 */}
      <FrameHeader className="flex-row flex-wrap items-center justify-between gap-3 pb-[calc(var(--frame-panel-header-py)+2px)]">
        <FrameTitle className="text-balance">{p.title}</FrameTitle>
        <span className="flex text-muted-foreground [&_svg]:size-4">{p.icon}</span>
      </FrameHeader>
      <FramePanel className="flex flex-1 flex-col gap-2.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="text-2xl font-medium tracking-tight text-foreground tabular-nums">
            {p.value}
            <span className="text-muted-foreground/40">{p.valueFaint}</span>
          </span>
          {p.badge ? <Badge variant={p.badge.variant}>{p.badge.label}</Badge> : null}
        </div>
        <div className="space-y-1 border-t pt-2.5 text-xs text-muted-foreground">
          <div>{p.description}</div>
          {p.comparisonLabel ? (
            <div>
              {p.comparisonLabel}: <span className="font-medium text-foreground">{p.comparisonValue}</span>
            </div>
          ) : null}
        </div>
      </FramePanel>
    </Frame>
  )
}

/** 所有 provider 里最近一次失败的时间，固定写成 MM-DD HH:mm。 */
function latestFailure(providers: Provider[]): string | null {
  let last: number | null = null
  for (const p of providers) {
    const ms = toMs(p.last_fail_at)
    if (ms != null && (last == null || ms > last)) last = ms
  }
  if (last == null) return null
  // 不走 toLocaleString：它跟着浏览器语言，同一台机器上会时而 "9/5/2026, 7:55:00 PM"
  // 时而 "2026/9/5 19:55"。
  const d = new Date(last)
  const two = (n: number) => (n < 10 ? `0${n}` : `${n}`)
  return `${two(d.getMonth() + 1)}-${two(d.getDate())} ${two(d.getHours())}:${two(d.getMinutes())}`
}
