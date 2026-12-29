// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  ArrowRight01Icon, CheckmarkCircle02Icon, HelpCircleIcon, Loading03Icon, RefreshCwIcon,
  SparklesIcon, TriangleAlertIcon,
} from '@hugeicons/core-free-icons'

import {
  api,
  type ApiError,
  type PlatformInterpretation,
  type PlatformReport,
} from '@/lib/api'
import { TraceSection } from '@/components/InvestigationDialog'
import { HintTip } from '@/components/hint-tip'
import { useT } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { stripOrdinal } from '@/lib/ordinal'
import { checkRowTarget } from '@/lib/troubleshootTarget'
import { platformCopy } from '@/locales/platform'
import { MetricGrid, type MetricCardData } from '@/components/shared/metric-grid'
import { CheckGroups } from '@/components/platform/CheckGroups'
import { SearchPerf } from '@/components/platform/SearchPerf'
import { TroubleshootButton, TroubleshootPanel } from '@/components/platform/Troubleshoot'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { PageHeader } from '@/components/shell/page-header'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'

/*
 * 平台体检 —— Splunk 自己健不健康，尤其"日志还进得来吗"。
 *
 * 判定全在后端（copilot_platform），是确定性规则、不调 LLM，所以这页进来就跑，
 * 不用等用户点。每条给出结论 + 可粘贴的处置建议：我们不代客户改 splunkd 配置，
 * 那需要 admin 写权限，而这个产品的前提是只读。
 *
 * 版式：顶上三张指标卡（`MetricGrid`），下面检查项按
 * 折叠分组排（`CheckGroups`：需处理 / 查不了 / 通过），"今天要
 * 处理哪几项"和"这项本来就正常"不再混在同一根列表里。
 */

/** 后端给的是 ISO 串；这一格只用得上时分。 */
function formatTime(iso: string) {
  const d = new Date(iso)
  return Number.isNaN(d.getTime())
    ? '—'
    : `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

export function PlatformOpsPage() {
  const t = useT(platformCopy)
  const [report, setReport] = useState<PlatformReport | null>(null)
  const [reading, setReading] = useState<PlatformInterpretation | null>(null)
  const [loading, setLoading] = useState(true)
  const [explaining, setExplaining] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [readError, setReadError] = useState<string | null>(null)
  const [tab, setTab] = useState<'checkup' | 'perf' | 'troubleshoot'>('checkup')

  // 切语言会重新拉一遍；只认最近一次 load 之后的结果，旧语言的迟到响应丢掉。
  const seq = useRef(0)

  const explain = useCallback(async (deep = false) => {
    const mine = seq.current
    setExplaining(true)
    setReadError(null)
    try {
      const r = await api.platformInterpret(deep)
      if (mine !== seq.current) return
      setReport(r.report)
      setReading(r.interpretation)
    } catch (e) {
      if (mine !== seq.current) return
      const err = e as ApiError
      if (!err?.upgradeNeeded)
        setReadError((err?.category === 'timeout' && err.friendly) || err?.message || t('errInterpret'))
    } finally {
      if (mine === seq.current) setExplaining(false)
    }
  }, [t])

  const load = useCallback(async () => {
    const mine = ++seq.current
    setLoading(true)
    setExplaining(false)
    setError(null)
    setReading(null)
    setReadError(null)
    try {
      const r = await api.platformCheckup()
      if (mine !== seq.current) return
      setReport(r)
      // 有真异常时不等用户点。健康的实例不烧 token，坏掉的实例不该还要多点一下
      // 才看得到该先做什么。版本里没有解读就不自动跑 —— 进页就弹升级框太吵，
      // 用户点「解读」按钮时再弹。
      // 整页在 FeatureGate 后面，能走到这里就是许可含这项。
      if (r.verdict === 'fail') void explain()
    } catch (e) {
      if (mine === seq.current) setError((e as ApiError)?.message ?? t('errCheckup'))
    } finally {
      if (mine === seq.current) setLoading(false)
    }
  }, [explain, t])

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- initial load on mount
    void load()
  }, [load])

  /* 通过 / 需处理（fail+warn）/ 查不了。fail 和 warn 合成一格：
   * 分开会让"今天要做几件事"变成两个数字相加，而这正是这一屏要回答的问题。
   * 严重程度没丢——每条自己的判定就在下面的列表里，也能直接筛。 */
  const cards = useMemo<MetricCardData[]>(() => {
    if (!report) return []
    const c = report.counts ?? {}
    const total = report.checks.length
    const todo = (c.fail ?? 0) + (c.warn ?? 0)
    return [
      {
        id: 'ok',
        title: t('kpiOk'),
        detail: t(total === 1 ? 'kpiOkLabelOne' : 'kpiOkLabel', { n: total }),
        value: String(c.ok ?? 0),
        tone: 'success',
        icon: <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={2} aria-hidden="true" />,
      },
      {
        id: 'todo',
        title: t('kpiTodo'),
        detail: t('kpiTodoLabel', { fail: c.fail ?? 0, warn: c.warn ?? 0 }),
        value: String(todo),
        tone: (c.fail ?? 0) > 0 ? 'destructive' : 'warning',
        badge:
          (c.fail ?? 0) > 0
            ? { label: t('verdictFail'), tone: 'destructive' }
            : todo > 0
              ? { label: t('verdictWarn'), tone: 'warning' }
              : undefined,
        icon: <HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} aria-hidden="true" />,
      },
      {
        id: 'unknown',
        title: t('kpiUnknown'),
        hint: t('kpiUnknownLabel'),
        value: String(c.unknown ?? 0),
        icon: <HugeiconsIcon icon={HelpCircleIcon} strokeWidth={2} aria-hidden="true" />,
      },
    ]
  }, [report, t])

  return (
    <div className="@container flex w-full flex-col gap-5">
      <PageHeader
        title={t('title')}
        actions={tab !== 'checkup' ? undefined : (
          <div className="flex items-center gap-2">
            {report && report.verdict !== 'ok' && !reading && (
              <Button variant="outline" onClick={() => void explain()} disabled={explaining}>
                <HugeiconsIcon
                  icon={explaining ? Loading03Icon : SparklesIcon}
                  strokeWidth={2}
                  className={cn('size-4', explaining && 'animate-spin')}
                />
                {explaining ? t('aiReading') : t('aiRead')}
              </Button>
            )}
            <Button onClick={() => void load()} disabled={loading || explaining}>
              <HugeiconsIcon
                icon={loading ? Loading03Icon : RefreshCwIcon}
                strokeWidth={2}
                className={cn('size-4', loading && 'animate-spin')}
              />
              {loading ? t('checking') : report ? t('recheck') : t('runCheckup')}
            </Button>
          </div>
        )}
      />

      <Tabs value={tab} onValueChange={(v) => setTab(v as 'checkup' | 'perf' | 'troubleshoot')} className="flex-col gap-5">
        <TabsList>
          <TabsTrigger value="checkup">{t('tabCheckup')}</TabsTrigger>
          <TabsTrigger value="perf">{t('tabPerf')}</TabsTrigger>
          <TabsTrigger value="troubleshoot">{t('tabTroubleshoot')}</TabsTrigger>
        </TabsList>
        <TabsContent value="perf">
          <SearchPerf />
        </TabsContent>
        <TabsContent value="troubleshoot">
          <TroubleshootPanel />
        </TabsContent>
        <TabsContent value="checkup" className="flex flex-col gap-5">

      {error && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      {report && (
        <>
          {/* 这批数据的时间戳，跟着体检结果走，不挂在大标题下面。原来前面还有一句
              总结论（「平台各项检查正常」），和下面三张卡说的是同一件事。 */}
          <p className="-mb-2 text-xs text-muted-foreground">
            {t('descDone', { time: formatTime(report.generated_at) })}
          </p>
          <section aria-label={t('secOverview')}>
            <MetricGrid cards={cards} className="@3xl:grid-cols-3 @5xl:grid-cols-3" />
          </section>

          {(reading || explaining || readError) && (
            <section aria-label={t('secAiRead')}>
              <ReadingCard reading={reading} busy={explaining} error={readError} onDig={() => void explain(true)} />
            </section>
          )}

          <section aria-label={t('secChecks')}>
            <CheckGroups
              checks={report.checks}
              rowAction={(id, key, row) => {
                const target = checkRowTarget(id, key, row)
                return target && <TroubleshootButton target={target} />
              }}
            />
          </section>
        </>
      )}

      {!report && loading && (
        <Frame spacing="sm">
          <FramePanel className="flex items-center gap-2 text-sm text-muted-foreground">
            <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
            {t('checkingCluster')}
          </FramePanel>
        </Frame>
      )}
        </TabsContent>
      </Tabs>
    </div>
  )
}

function ReadingCard({
  reading,
  busy,
  error,
  onDig,
}: {
  reading: PlatformInterpretation | null
  busy: boolean
  error: string | null
  onDig: () => void
}) {
  const t = useT(platformCopy)
  return (
    <Frame spacing="sm" aria-busy={busy || undefined}>
      <FrameHeader className="flex-row items-center justify-between gap-2">
        <FrameTitle className="flex items-center gap-2 text-xs">
          <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} className="size-3.5" />
          {t('aiRead')}
          {reading && reading.rag_chunks_used > 0 && (
            <span className="font-normal text-muted-foreground">
              {t(reading.rag_chunks_used === 1 ? 'aiRagUsedOne' : 'aiRagUsed', { n: reading.rag_chunks_used })}
            </span>
          )}
          {reading?.degraded && (
            <HintTip text={t('aiDegraded')} />
          )}
        </FrameTitle>
        {reading?.can_dig && (
          <Button variant="outline" size="sm" onClick={onDig} disabled={busy}>
            {busy && <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3.5 animate-spin" />}
            {busy ? t('aiDigging') : t('aiDig')}
          </Button>
        )}
      </FrameHeader>
      <FramePanel className="flex flex-col gap-3">
        {busy && !reading && (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
            {t('aiThinking')}
          </div>
        )}
        {error && <div className="text-sm text-destructive">{error}</div>}

        {reading && (
          <>
            <p className="text-sm leading-relaxed">{reading.conclusion}</p>
            {reading.actions.length > 0 && (
              <ol className="flex flex-col gap-2.5">
                {reading.actions.map((a, i) => (
                  <li key={i} className="flex gap-2.5">
                    <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full bg-primary font-mono text-11 text-primary-foreground">
                      {i + 1}
                    </span>
                    <div className="flex min-w-0 flex-col gap-1">
                      <div className="text-sm font-medium">{stripOrdinal(a.title)}</div>
                      {a.why && (
                        <p className="text-sm leading-relaxed text-muted-foreground">{a.why}</p>
                      )}
                      {a.how && (
                        <pre className="overflow-x-auto rounded-lg bg-muted/50 px-3 py-2 font-mono text-11 leading-[1.5] whitespace-pre-wrap">
                          {a.how}
                        </pre>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            )}
            {!!reading.tool_trace?.length && (
              <Collapsible>
                <CollapsibleTrigger render={<Button variant="ghost" size="sm" className="self-start text-muted-foreground" />}>
                  {t(reading.tool_trace.length === 1 ? 'aiTraceOne' : 'aiTrace', { n: reading.tool_trace.length })}
                  <HugeiconsIcon icon={ArrowRight01Icon} strokeWidth={2} className="size-3.5 transition-transform in-data-panel-open:rotate-90" aria-hidden="true" />
                </CollapsibleTrigger>
                <CollapsibleContent className="pt-2">
                  <TraceSection trace={reading.tool_trace} total={reading.agentic_steps} />
                </CollapsibleContent>
              </Collapsible>
            )}
          </>
        )}
      </FramePanel>
    </Frame>
  )
}
