// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { CopyIcon, SparklesIcon, VolumeMute01Icon } from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import { api, type NoiseRule, type NoiseStats, type NoiseSuggestion } from '@/lib/api'
import { copyText } from '@/lib/clipboard'
import { useT } from '@/lib/i18n'
import { severityBadgeVariant } from '@/lib/severity'
import { triageCopy } from '@/locales/triage'
import { Badge } from '@/components/reui/badge'
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Button } from '@/components/ui/button'
import { GatedButton } from '@/components/gated-button'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

/*
 * 降噪建议（P1）。一张按规则的表（量 / 误报率 / 高频主体）→ 行内「建议」→
 * 三类建议卡，每张带后端用真数据算出的「预计减少 N 条」→ 「应用」（admin）/
 * 「复制」→ 应用后行上「已降噪 · 撤销」。
 *
 * 面板默认收起：统计要扫 notable + 两个 KV 集合，进分诊页的人未必要看它。
 */

/* 误报率用严重度那套刻度上色，不另起调色板。 */
function fpVariant(rate: number) {
  return severityBadgeVariant(rate >= 0.8 ? 'critical' : rate >= 0.6 ? 'high' : rate >= 0.3 ? 'medium' : 'low')
}

export function NoisePanel() {
  const t = useT(triageCopy)
  const [stats, setStats] = useState<NoiseStats | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [suggestions, setSuggestions] = useState<Record<string, { loading: boolean; result?: Awaited<ReturnType<typeof api.noiseSuggest>>; error?: string }>>({})
  const [applied, setApplied] = useState<Record<string, string>>({})
  // One apply / revert per rule at a time: a second apply would back up the
  // already-edited rule (the backend now keeps the first backup either way).
  const [busy, setBusy] = useState<Record<string, boolean>>({})

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      setStats(await api.noiseStats())
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  async function suggest(rule: NoiseRule) {
    setOpen(rule.rule_name)
    if (suggestions[rule.rule_name]?.result) return
    setSuggestions((s) => ({ ...s, [rule.rule_name]: { loading: true } }))
    try {
      const result = await api.noiseSuggest(rule)
      setSuggestions((s) => ({ ...s, [rule.rule_name]: { loading: false, result } }))
    } catch (e) {
      setSuggestions((s) => ({ ...s, [rule.rule_name]: { loading: false, error: e instanceof Error ? e.message : String(e) } }))
    }
  }

  async function apply(rule: string, s: NoiseSuggestion) {
    if (busy[rule]) return
    setBusy((b) => ({ ...b, [rule]: true }))
    try {
      await api.suppressApply(rule, s)
      setApplied((a) => ({ ...a, [rule]: s.kind }))
      toast.success(t('noiseApplied', { rule }))
    } catch (e) {
      toast.error(t('noiseApplyErr', { err: e instanceof Error ? e.message : String(e) }))
    } finally {
      setBusy((b) => ({ ...b, [rule]: false }))
    }
  }

  async function revert(rule: string) {
    if (busy[rule]) return
    setBusy((b) => ({ ...b, [rule]: true }))
    try {
      await api.suppressRevert(rule)
      setApplied((a) => { const n = { ...a }; delete n[rule]; return n })
      toast.success(t('noiseReverted', { rule }))
    } catch (e) {
      toast.error(t('noiseApplyErr', { err: e instanceof Error ? e.message : String(e) }))
    } finally {
      setBusy((b) => ({ ...b, [rule]: false }))
    }
  }

  const failedSources = stats ? Object.entries(stats.sources).filter(([, v]) => v !== 'ok').map(([k]) => k) : []
  const days = stats?.days ?? 30

  return (
    <section aria-label={t('noiseTitle')}>
      <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col">
        <FrameHeader className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <FrameTitle className="inline-flex items-center gap-1.5">
              <HugeiconsIcon icon={VolumeMute01Icon} strokeWidth={2} className="size-4" aria-hidden="true" />
              {t('noiseTitle')}
            </FrameTitle>
            <FrameDescription>{t('noiseDesc', { days })}</FrameDescription>
          </div>
          {!stats && (
            <Button size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
              {loading ? t('noiseLoading') : t('noiseOpen')}
            </Button>
          )}
        </FrameHeader>
        {(loading || stats || error) && (
          <FramePanel className="flex flex-col gap-3 bg-card shadow-none!">
            {loading && <Skeleton className="h-24 w-full" />}
            {error && (
              <Alert variant="destructive"><AlertDescription>{t('noiseErr', { err: error })}</AlertDescription></Alert>
            )}
            {failedSources.length > 0 && (
              <Alert variant="warning"><AlertDescription>{t('noiseSourceErr', { sources: failedSources.join(', ') })}</AlertDescription></Alert>
            )}
            {stats && stats.rules.length === 0 && !loading && (
              <p className="text-13 text-muted-foreground">{t('noiseEmpty')}</p>
            )}
            {stats && stats.rules.length > 0 && (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('noiseColRule')}</TableHead>
                    <TableHead className="text-right">{t('noiseColTotal', { days })}</TableHead>
                    <TableHead>{t('noiseColFpRate')}</TableHead>
                    <TableHead>{t('noiseColSubjects')}</TableHead>
                    <TableHead className="w-40 text-right">{t('noiseColActions')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {stats.rules.map((r) => (
                    <RuleRows
                      key={r.rule_name}
                      rule={r}
                      days={days}
                      open={open === r.rule_name}
                      state={suggestions[r.rule_name]}
                      appliedKind={applied[r.rule_name]}
                      busy={!!busy[r.rule_name]}
                      onSuggest={() => void suggest(r)}
                      onClose={() => setOpen(null)}
                      onApply={(s) => void apply(r.rule_name, s)}
                      onRevert={() => void revert(r.rule_name)}
                    />
                  ))}
                </TableBody>
              </Table>
            )}
          </FramePanel>
        )}
      </Frame>
    </section>
  )
}

function RuleRows({ rule, days, open, state, appliedKind, busy, onSuggest, onClose, onApply, onRevert }: {
  rule: NoiseRule
  days: number
  open: boolean
  state?: { loading: boolean; result?: Awaited<ReturnType<typeof api.noiseSuggest>>; error?: string }
  appliedKind?: string
  busy: boolean
  onSuggest: () => void
  onClose: () => void
  onApply: (s: NoiseSuggestion) => void
  onRevert: () => void
}) {
  const t = useT(triageCopy)
  return (
    <>
      <TableRow>
        <TableCell className="max-w-64">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="truncate font-medium" title={rule.rule_name}>{rule.rule_name}</span>
            {rule.noisy && <Badge size="sm" variant="destructive-light">{t('noiseNoisy')}</Badge>}
            {appliedKind && <Badge size="sm" variant="success-light">{kindLabel(t, appliedKind)}</Badge>}
          </div>
          <div className="text-11 text-muted-foreground">
            {t('noiseJudged', { judged: rule.judged, fp: rule.fp, tp: rule.tp })}
          </div>
        </TableCell>
        <TableCell className="text-right tabular-nums">{rule.total}</TableCell>
        <TableCell>
          <Badge size="sm" variant={fpVariant(rule.fp_rate)}>{Math.round(rule.fp_rate * 100)}%</Badge>
        </TableCell>
        <TableCell>
          <div className="flex flex-wrap gap-1">
            {rule.top_subjects.slice(0, 3).map((s) => (
              <Badge key={`${s.field}:${s.value}`} size="sm" variant={s.fp_share > 0.8 ? 'warning-light' : 'outline'} title={`${s.field}=${s.value} · ${s.count} · FP ${Math.round(s.fp_share * 100)}%`}>
                <span className="font-mono">{s.value}</span>
                <span className="ml-1 tabular-nums text-muted-foreground">{s.count}</span>
              </Badge>
            ))}
          </div>
        </TableCell>
        <TableCell className="text-right">
          <div className="flex justify-end gap-1">
            {appliedKind && (
              <GatedButton gate="admin" size="sm" variant="ghost" onClick={onRevert} disabled={busy}>{t('noiseRevert')}</GatedButton>
            )}
            {/* op=suggest needs write (it is a model call). */}
            <GatedButton gate="write" size="sm" variant={open ? 'secondary' : 'outline'} onClick={open ? onClose : onSuggest}>
              <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} className="size-3.5" aria-hidden="true" />
              {t('noiseSuggest')}
            </GatedButton>
          </div>
        </TableCell>
      </TableRow>
      {open && (
        <TableRow className="hover:bg-transparent">
          <TableCell colSpan={5} className="whitespace-normal bg-muted/30">
            {state?.loading && <p className="text-13 text-muted-foreground">{t('noiseSuggesting')}</p>}
            {state?.error && <Alert variant="destructive"><AlertDescription>{state.error}</AlertDescription></Alert>}
            {state?.result && (
              <div className="flex flex-col gap-2">
                {!state.result.applicable && <p className="text-12 text-muted-foreground">{t('noiseNotSavedSearch')}</p>}
                {state.result.suggestions.length === 0 && <p className="text-13 text-muted-foreground">{t('noiseNoSuggestions')}</p>}
                <div className="grid gap-2 @xl:grid-cols-3">
                  {state.result.suggestions.map((s) => (
                    <SuggestionCard
                      key={s.kind}
                      s={s}
                      days={days}
                      applicable={state.result!.applicable}
                      busy={busy}
                      onApply={() => onApply(s)}
                    />
                  ))}
                </div>
              </div>
            )}
          </TableCell>
        </TableRow>
      )}
    </>
  )
}

function kindLabel(t: ReturnType<typeof useT<keyof typeof triageCopy.zh>>, kind: string): string {
  return kind === 'threshold' ? t('noiseKindThreshold') : kind === 'suppress' ? t('noiseKindSuppress') : t('noiseKindExclude')
}

function SuggestionCard({ s, days, applicable, busy, onApply }: { s: NoiseSuggestion; days: number; applicable: boolean; busy: boolean; onApply: () => void }) {
  const t = useT(triageCopy)
  const text = s.kind === 'suppress'
    ? t('noiseSuppressLine', { fields: (s.fields ?? []).join(','), period: s.period ?? '' })
    : (s.spl ?? '')
  const est = s.estimate
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-md border border-border bg-card p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-13 font-medium">{kindLabel(t, s.kind)}</span>
        {est.ok && est.reduction != null
          ? <Badge size="sm" variant={est.reduction > 0 ? 'success-light' : 'outline'}>−{est.reduction}</Badge>
          : <Badge size="sm" variant="warning-light">?</Badge>}
      </div>
      <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 font-mono text-11">{text}</pre>
      <p className="text-12 text-muted-foreground">{s.rationale}</p>
      {s.risk && <p className="text-11 text-warning-foreground">{t('noiseRisk')}：{s.risk}</p>}
      <p className="text-11 text-muted-foreground">
        {est.ok && est.reduction != null
          ? t(est.reduction === 1 ? 'noiseEstimateOne' : 'noiseEstimate', { n: est.reduction, before: est.before ?? 0, after: est.after ?? 0, days })
          : t('noiseEstimateUnverified', { reason: est.reason })}
      </p>
      <div className="flex justify-end gap-1">
        <Button size="sm" variant="ghost" onClick={() => void copyText(text).then(() => toast.success(t('noiseCopied')))}>
          <HugeiconsIcon icon={CopyIcon} strokeWidth={2} className="size-3.5" aria-hidden="true" />
          {t('noiseCopy')}
        </Button>
        {applicable && (
          <GatedButton gate="admin" size="sm" onClick={onApply} disabled={busy}>{t('noiseApply')}</GatedButton>
        )}
      </div>
    </div>
  )
}
