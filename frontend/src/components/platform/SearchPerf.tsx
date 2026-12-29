// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  Clock01Icon, Copy01Icon, Loading03Icon, SparklesIcon, TimeQuarterPassIcon,
  TriangleAlertIcon, Undo02Icon,
} from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import { api, type ApiError, type SlowSearch, type SlowSearchReport, type SplAdvice } from '@/lib/api'
import { copyText } from '@/lib/clipboard'
import { useT } from '@/lib/i18n'
import { platformCopy } from '@/locales/platform'
import { MetricGrid, type MetricCardData } from '@/components/shared/metric-grid'
import { TroubleshootButton } from '@/components/platform/Troubleshoot'
import { GatedButton } from '@/components/gated-button'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Badge } from '@/components/reui/badge'
import { Frame, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

/*
 * 搜索性能 —— 这台 search head 的时间花在谁身上，以及每条能怎么改。
 *
 * 数据来自 _audit（后端 copilot_spl_advisor 折叠），进页就拉，不调 LLM；「优化」
 * 才调，返回的改写附带一次真试跑（语法 + 结果数对比），所以「应用」按钮旁边
 * 永远有证据而不是承诺。应用只对 saved search 有意义（临时搜索没地方写），
 * 且是 admin 动作；写前后端已备份，回滚一键。
 */

const GAIN_TONE = { none: 'secondary', low: 'secondary', medium: 'info', high: 'success' } as const

function fmtEff(e: number | null) {
  return e == null ? '—' : `${(e * 100).toFixed(e < 0.01 ? 2 : 0)}%`
}

export function SearchPerf() {
  const t = useT(platformCopy)
  const [report, setReport] = useState<SlowSearchReport | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [open, setOpen] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setReport(await api.slowSearches())
    } catch (e) {
      setError((e as ApiError)?.message ?? t('perfErrLoad'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- load on mount; the loading flag is set first
    void load()
  }, [load])

  const cards = useMemo<MetricCardData[]>(() => {
    if (!report) return []
    const top = report.searches[0]
    const sk = report.scheduler
    return [
      {
        id: 'total',
        title: t('perfKpiTotal'),
        detail: t('perfKpiTotalLabel', { days: report.days, n: report.searches.length }),
        value: `${Math.round(report.total_run_s)} s`,
        icon: <HugeiconsIcon icon={Clock01Icon} strokeWidth={2} aria-hidden="true" />,
      },
      {
        id: 'skip',
        title: t('perfKpiSkip'),
        detail: t('perfKpiSkipLabel', { skipped: sk.skipped, total: sk.total }),
        value: sk.ratio == null ? '—' : `${(sk.ratio * 100).toFixed(1)}%`,
        tone: sk.ratio != null && sk.ratio >= 0.2 ? 'destructive' : sk.ratio != null && sk.ratio >= 0.05 ? 'warning' : undefined,
        icon: <HugeiconsIcon icon={TimeQuarterPassIcon} strokeWidth={2} aria-hidden="true" />,
      },
      {
        id: 'top',
        title: t('perfKpiTop'),
        detail: top ? t('perfKpiTopLabel', { s: top.max_s, runs: top.runs }) : '—',
        value: top ? `${top.total_s} s` : '—',
        tone: top && top.max_s >= 60 ? 'warning' : undefined,
        icon: <HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} aria-hidden="true" />,
      },
    ]
  }, [report, t])

  return (
    <div className="flex flex-col gap-5">
      {error && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {report && <MetricGrid cards={cards} className="@3xl:grid-cols-3 @5xl:grid-cols-3" />}

      <Frame spacing="sm">
        <FrameHeader>
          <FrameTitle className="text-xs">{t('tabPerf')}</FrameTitle>
        </FrameHeader>
        <FramePanel className="p-0">
          {loading && !report && (
            <div className="flex items-center gap-2 p-4 text-sm text-muted-foreground">
              <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
            </div>
          )}
          {report && report.searches.length === 0 && (
            <p className="p-4 text-sm text-muted-foreground">{t('perfEmpty', { days: report.days })}</p>
          )}
          {report && report.searches.length > 0 && (
            <Table className="w-full table-fixed">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-auto">{t('perfColSpl')}</TableHead>
                  <TableHead className="w-16 text-right">{t('perfColRuns')}</TableHead>
                  <TableHead className="w-24 text-right">{t('perfColTotal')}</TableHead>
                  <TableHead className="w-32 text-right">{t('perfColEff')}</TableHead>
                  <TableHead className="w-40">{t('perfColSaved')}</TableHead>
                  <TableHead className="w-36" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {report.searches.map((row, i) => (
                  <SlowRow key={i} row={row} open={open === i} onToggle={() => setOpen(open === i ? null : i)} />
                ))}
              </TableBody>
            </Table>
          )}
        </FramePanel>
      </Frame>
    </div>
  )
}

function SlowRow({ row, open, onToggle }: { row: SlowSearch; open: boolean; onToggle: () => void }) {
  const t = useT(platformCopy)
  const [advice, setAdvice] = useState<SplAdvice | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const optimize = async () => {
    if (advice) {
      onToggle()
      return
    }
    setBusy(true)
    setErr(null)
    try {
      setAdvice(await api.splAdvise(row))
      if (!open) onToggle()
    } catch (e) {
      const a = e as ApiError
      if (!a?.upgradeNeeded) setErr(a?.message || t('perfErrAdvise'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      <TableRow>
        <TableCell className="max-w-0">
          {/* span，不是 code：Splunk Web 自己的 code 样式（白底红字）会压过来。 */}
          <span className="block truncate font-mono text-11" title={row.spl}>{row.spl}</span>
          {err && <div className="mt-1 text-11 text-destructive">{err}</div>}
        </TableCell>
        <TableCell className="text-right font-mono text-xs">{row.runs}</TableCell>
        <TableCell className="text-right font-mono text-xs">{row.total_s} s</TableCell>
        <TableCell className="text-right font-mono text-xs">{fmtEff(row.scan_efficiency)}</TableCell>
        <TableCell className="truncate text-xs text-muted-foreground" title={row.savedsearch}>
          {row.savedsearch || t('perfAdhoc')}
        </TableCell>
        <TableCell>
          <div className="flex items-center justify-end gap-1">
            <TroubleshootButton iconOnly target={row.savedsearch ? { flow: 'slow', savedsearch: row.savedsearch } : { flow: 'slow', spl: row.spl }} />
            <Button size="sm" variant="outline" onClick={() => void optimize()} disabled={busy}>
              <HugeiconsIcon icon={busy ? Loading03Icon : SparklesIcon} strokeWidth={2} className={busy ? 'size-3.5 animate-spin' : 'size-3.5'} />
              {busy ? t('perfOptimizing') : t('perfOptimize')}
            </Button>
          </div>
        </TableCell>
      </TableRow>
      {open && advice && (
        <TableRow className="hover:bg-transparent">
          <TableCell colSpan={6} className="bg-muted/30 p-4">
            <AdvicePanel row={row} advice={advice} />
          </TableCell>
        </TableRow>
      )}
    </>
  )
}

function AdvicePanel({ row, advice }: { row: SlowSearch; advice: SplAdvice }) {
  const t = useT(platformCopy)
  const [applied, setApplied] = useState(false)
  const [busy, setBusy] = useState(false)
  const opt = advice.optimized_spl?.trim() || ''
  const changed = !!opt && opt !== row.spl.trim()
  const gain = advice.estimated_gain ?? 'none'
  const v = advice.verified

  const verifiedLine = (() => {
    if (!v) return null
    if (v.optimized.syntax_ok === false) return { tone: 'destructive', text: t('perfVerifiedFail', { error: v.optimized.error ?? '' }) }
    if (v.count_equal === true) return { tone: 'success', text: t('perfVerifiedEqual', { a: v.original.count ?? '?', b: v.optimized.count ?? '?' }) }
    if (v.count_equal === false) return { tone: 'warning', text: t('perfVerifiedDiff', { a: v.original.count ?? '?', b: v.optimized.count ?? '?' }) }
    return null
  })()

  const apply = async () => {
    setBusy(true)
    try {
      await api.splApply(row.savedsearch, opt)
      setApplied(true)
      toast.success(t('perfApplied', { name: row.savedsearch }))
    } catch (e) {
      toast.error((e as ApiError)?.message ?? t('perfErrAdvise'))
    } finally {
      setBusy(false)
    }
  }
  const revert = async () => {
    setBusy(true)
    try {
      await api.splRevert(row.savedsearch)
      setApplied(false)
      toast.success(t('perfReverted', { name: row.savedsearch }))
    } catch (e) {
      toast.error((e as ApiError)?.message ?? t('perfErrAdvise'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex flex-col gap-3 text-sm">
      {advice.summary && (
        <div>
          <div className="text-11 font-medium uppercase tracking-wide text-muted-foreground">{t('perfSummary')}</div>
          <p className="leading-relaxed">{advice.summary}</p>
        </div>
      )}
      {!!advice.risks?.length && (
        <div>
          <div className="text-11 font-medium uppercase tracking-wide text-muted-foreground">{t('perfRisks')}</div>
          <ul className="list-disc pl-5 leading-relaxed">
            {advice.risks.map((r, i) => (
              <li key={i}><span className="font-mono text-11 text-muted-foreground">{r.kind}</span> {r.detail}</li>
            ))}
          </ul>
        </div>
      )}
      {changed ? (
        <>
          <div className="flex items-center gap-2">
            <span className="text-11 font-medium uppercase tracking-wide text-muted-foreground">{t('perfGain')}</span>
            <Badge variant={GAIN_TONE[gain]}>{t(`perfGain${gain[0].toUpperCase()}${gain.slice(1)}` as 'perfGainNone')}</Badge>
            {advice.equivalent === false && <Badge variant="warning">≠</Badge>}
          </div>
          <pre className="overflow-x-auto rounded-lg bg-background px-3 py-2 font-mono text-11 leading-[1.5] whitespace-pre-wrap">{opt}</pre>
          {!!advice.why?.length && (
            <div>
              <div className="text-11 font-medium uppercase tracking-wide text-muted-foreground">{t('perfWhy')}</div>
              <ul className="list-disc pl-5 leading-relaxed">{advice.why.map((w, i) => <li key={i}>{w}</li>)}</ul>
            </div>
          )}
          {verifiedLine && (
            <div className={`text-xs ${verifiedLine.tone === 'destructive' ? 'text-destructive' : verifiedLine.tone === 'warning' ? 'text-warning-foreground' : 'text-muted-foreground'}`}>
              {t('perfVerified', { window: v?.window ?? '' })} · {verifiedLine.text}
            </div>
          )}
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => void copyText(opt).then(() => toast.success(t('perfCopied')))}>
              <HugeiconsIcon icon={Copy01Icon} strokeWidth={2} className="size-3.5" />{t('perfCopy')}
            </Button>
            {row.savedsearch && !applied && (
              <GatedButton gate="admin" size="sm" onClick={() => void apply()} disabled={busy || v?.optimized.syntax_ok === false}>
                {t('perfApply')}
              </GatedButton>
            )}
            {row.savedsearch && applied && (
              <GatedButton gate="admin" size="sm" variant="outline" onClick={() => void revert()} disabled={busy}>
                <HugeiconsIcon icon={Undo02Icon} strokeWidth={2} className="size-3.5" />{t('perfRevert')}
              </GatedButton>
            )}
          </div>
        </>
      ) : (
        <p className="text-muted-foreground">{t('perfNoChange')}</p>
      )}
    </div>
  )
}
