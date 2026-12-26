// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useMemo, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  ArrowLeft01Icon, ArrowRight01Icon, CheckmarkCircle02Icon, Download04Icon, Loading03Icon,
  PlayIcon, RefreshCwIcon, SparklesIcon, TriangleAlertIcon, Undo02Icon, UploadCircle01Icon,
} from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import {
  api,
  type ApiError,
  type OnboardAnalysis,
  type OnboardCim,
  type OnboardCoverage,
  type OnboardSpec,
} from '@/lib/api'
import { useT } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { onboardCopy, type OnboardKey } from '@/locales/onboard'
import { MetricGrid, type MetricCardData } from '@/components/shared/metric-grid'
import { GatedButton } from '@/components/gated-button'
import { HintTip } from '@/components/hint-tip'
import { IndexCombobox } from '@/components/IndexCombobox'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Badge } from '@/components/reui/badge'
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { PageHeader } from '@/components/shell/page-header'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Textarea } from '@/components/ui/textarea'
import { commonCopy } from '@/locales/common'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'

/*
 * 数据接入 —— Splunk 独有的一页（Elastic 版没有）。三步向导，每一步只做一件事：
 *   1 样本   粘贴 / 从 sourcetype 采样 → 启发式识别（不烧 token）
 *   2 配置   LLM 出 spec，后端渲染成 props.conf；这里可直接改文本
 *   3 试跑   真数据算每字段抽取率 + CIM 必填校验 → 写入目标 app 的 local/（admin）
 *
 * 状态是线性的（step 只前进 / 后退一格），不做路由 search 持久化——一次接入
 * 就是几分钟的事，刷新丢了重来比维护一套可恢复状态便宜。
 */

type Step = 1 | 2 | 3
type Source = 'paste' | 'sourcetype'

const FMT_KEY: Record<OnboardAnalysis['format'], OnboardKey> = {
  json: 'fmtJson', kv: 'fmtKv', csv: 'fmtCsv', syslog: 'fmtSyslog', multiline: 'fmtMultiline',
  text: 'fmtText', empty: 'fmtEmpty', unknown: 'fmtUnknown',
}

function pct(r: number) {
  return `${Math.round(r * 100)}%`
}

function download(name: string, text: string) {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
  a.download = name
  a.click()
  URL.revokeObjectURL(a.href)
}

export function OnboardPage() {
  const t = useT(onboardCopy)
  const c = useT(commonCopy)
  const [step, setStep] = useState<Step>(1)
  const [source, setSource] = useState<Source>('paste')
  const [pasted, setPasted] = useState('')
  const [index, setIndex] = useState('')
  const [sourcetype, setSourcetype] = useState('')
  const [target, setTarget] = useState('')

  const [sample, setSample] = useState('')
  const [sampleSource, setSampleSource] = useState('')
  const [analysis, setAnalysis] = useState<OnboardAnalysis | null>(null)
  const [spec, setSpec] = useState<OnboardSpec | null>(null)
  const [props, setProps] = useState('')
  const [transforms, setTransforms] = useState('')
  // Keep the editor once generate produced transforms: clearing the text used
  // to unmount it, with no way back short of regenerating.
  const [hasTransforms, setHasTransforms] = useState(false)
  const [engine, setEngine] = useState('')
  const [coverage, setCoverage] = useState<OnboardCoverage | null>(null)
  const [cim, setCim] = useState<OnboardCim | null>(null)
  const [spl, setSpl] = useState('')
  const [app, setApp] = useState('search')
  const [applied, setApplied] = useState<string | null>(null)
  // App the last Apply in this flow wrote to; Roll back is offered only then.
  const [wroteApp, setWroteApp] = useState<string | null>(null)
  const [confirmRollback, setConfirmRollback] = useState(false)

  const [busy, setBusy] = useState<'' | 'analyze' | 'generate' | 'dryrun' | 'apply' | 'rollback'>('')
  const [error, setError] = useState<string | null>(null)

  const fail = useCallback((e: unknown, key: OnboardKey) => {
    setError((e as ApiError)?.message || t(key))
  }, [t])

  const effectiveTarget = target || (source === 'sourcetype' ? sourcetype : '')

  const analyze = useCallback(async () => {
    setBusy('analyze')
    setError(null)
    try {
      const r = await api.onboardAnalyze(
        source === 'paste' ? { sample: pasted } : { index, sourcetype },
      )
      setSample(r.sample)
      setSampleSource(r.sampleSource)
      setAnalysis(r.analysis)
      if (!target && source === 'sourcetype') setTarget(sourcetype)
    } catch (e) {
      fail(e, 'errAnalyze')
    } finally {
      setBusy('')
    }
  }, [fail, index, pasted, source, sourcetype, target])

  const generate = useCallback(async () => {
    if (!effectiveTarget) {
      setError(t('needSourcetype'))
      return
    }
    setBusy('generate')
    setError(null)
    try {
      const r = await api.onboardGenerate({
        sample, sourcetype: effectiveTarget, index: index || undefined, analysis: analysis ?? undefined,
      })
      setSpec(r.spec)
      setProps(r.propsConf)
      setTransforms(r.transformsConf)
      setHasTransforms(!!r.transformsConf)
      setEngine(r.engine)
      setCoverage(null)
      setCim(null)
      setApplied(null)
      setWroteApp(null)
      setStep(2)
    } catch (e) {
      fail(e, 'errGenerate')
    } finally {
      setBusy('')
    }
  }, [analysis, effectiveTarget, fail, index, sample, t])

  const dryrun = useCallback(async () => {
    if (!spec) return
    if (!index || !sourcetype) {
      setError(t('needIndexForDryrun'))
      return
    }
    setBusy('dryrun')
    setError(null)
    try {
      const r = await api.onboardDryrun({ index, sourcetype, spec, props })
      setCoverage(r.coverage)
      setCim(r.cim)
      setSpl(r.spl)
      setStep(3)
    } catch (e) {
      fail(e, 'errDryrun')
    } finally {
      setBusy('')
    }
  }, [fail, index, props, sourcetype, spec, t])

  const apply = useCallback(async () => {
    setBusy('apply')
    setError(null)
    try {
      const r = await api.onboardApply({ app, props, transforms: transforms || undefined })
      if (!r) throw new Error('empty result')
      const msg = t(r.reloaded ? 'applyDone' : 'applyDoneNoReload', { path: r.props.path })
      setApplied(msg + (r.props.backup ? ` ${t('applyBackup', { backup: r.props.backup })}` : ''))
      setWroteApp(app)
      toast.success(msg)
    } catch (e) {
      fail(e, 'errApply')
    } finally {
      setBusy('')
    }
  }, [app, fail, props, t, transforms])

  // Confirmed via the AlertDialog below; targets the app Apply wrote to,
  // even if the app field was edited afterwards.
  const rollback = useCallback(async () => {
    if (!wroteApp) return
    setBusy('rollback')
    setError(null)
    try {
      const r = await api.onboardRollback({ app: wroteApp })
      const from = r?.props.restored_from || r?.transforms.restored_from
      const msg = from
        ? t('rollbackDone', { backup: from })
        : r?.props.removed ? t('rollbackRemoved', { path: r.props.path }) : t('rollbackNothing')
      setApplied(msg)
      setWroteApp(null)
      toast.success(msg)
    } catch (e) {
      fail(e, 'errRollback')
    } finally {
      setBusy('')
    }
  }, [fail, t, wroteApp])

  const reset = () => {
    setStep(1)
    setAnalysis(null)
    setSpec(null)
    setCoverage(null)
    setCim(null)
    setApplied(null)
    setWroteApp(null)
    setError(null)
  }

  const cards = useMemo<MetricCardData[]>(() => {
    if (!analysis) return []
    return [
      { id: 'fmt', title: t('kpiFormat'), detail: sampleSource === 'sourcetype' ? t('sampleSourceSourcetype') : t('sampleSourcePaste'),
        value: t(FMT_KEY[analysis.format] ?? 'fmtUnknown'), icon: <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} aria-hidden="true" /> },
      { id: 'lines', title: t('kpiLines'), detail: '', value: String(analysis.line_count),
        icon: <HugeiconsIcon icon={UploadCircle01Icon} strokeWidth={2} aria-hidden="true" /> },
      { id: 'ts', title: t('kpiTimestamp'), detail: analysis.timestamp?.value ?? '',
        value: analysis.timestamp?.time_format ?? t('kpiTimestampNone'),
        tone: analysis.timestamp ? 'success' : 'warning',
        icon: <HugeiconsIcon icon={analysis.timestamp ? CheckmarkCircle02Icon : TriangleAlertIcon} strokeWidth={2} aria-hidden="true" /> },
      { id: 'fields', title: t('kpiFields'), detail: analysis.fields.slice(0, 6).join(', '), value: String(analysis.fields.length),
        icon: <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={2} aria-hidden="true" /> },
    ]
  }, [analysis, sampleSource, t])

  const spin = (name: typeof busy) => (
    <HugeiconsIcon icon={busy === name ? Loading03Icon : PlayIcon} strokeWidth={2}
      className={cn('size-4', busy === name && 'animate-spin')} />
  )

  return (
    <div className="@container flex w-full flex-col gap-5">
      <PageHeader
        title={t('title')}
        actions={
          step > 1 ? (
            <Button variant="outline" onClick={reset}>
              <HugeiconsIcon icon={RefreshCwIcon} strokeWidth={2} className="size-4" />
              {t('restart')}
            </Button>
          ) : undefined
        }
      />

      <ol className="flex items-center gap-2 text-xs text-muted-foreground" aria-label={t('stepsLabel')}>
        {([1, 2, 3] as Step[]).map((s) => (
          <li key={s} aria-current={step === s ? 'step' : undefined} className={cn('flex items-center gap-1.5', step === s && 'text-foreground font-medium')}>
            <span className={cn('flex size-5 items-center justify-center rounded-full border font-mono text-11',
              step >= s ? 'border-primary bg-primary text-primary-foreground' : 'border-border')}>{s}</span>
            {t(`step${s}` as OnboardKey)}
            {s < 3 && <span className="mx-1 h-px w-6 bg-border" />}
          </li>
        ))}
      </ol>

      {error && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}

      {/* ── step 1：样本 ─────────────────────────────────────────────── */}
      {step === 1 && (
        <>
          <Frame spacing="sm">
            <FramePanel className="flex flex-col gap-4">
              <Tabs value={source} onValueChange={(v) => setSource(v as Source)}>
                <TabsList>
                  <TabsTrigger value="paste">{t('srcPaste')}</TabsTrigger>
                  <TabsTrigger value="sourcetype">{t('srcSourcetype')}</TabsTrigger>
                </TabsList>
                <TabsContent value="paste" className="mt-3">
                  <Textarea
                    value={pasted}
                    onChange={(e) => setPasted(e.target.value)}
                    placeholder={t('samplePlaceholder')}
                    aria-label={t('sampleLabel')}
                    rows={10}
                    className="font-mono text-12"
                  />
                  <p className="mt-1.5 text-xs text-muted-foreground">{t('sampleHint')}</p>
                </TabsContent>
                <TabsContent value="sourcetype" className="mt-3">
                  <div className="w-full sm:w-[420px]">
                    <IndexCombobox
                      value={index}
                      onChange={(v) => { setIndex(v); setSourcetype('') }}
                      sourcetype={sourcetype}
                      onSourcetypeChange={setSourcetype}
                      placeholder={t('indexPlaceholder')}
                      disabled={busy !== ''}
                    />
                  </div>
                </TabsContent>
              </Tabs>

              <div className="flex flex-wrap items-end gap-3">
                <div className="flex w-full flex-col gap-1.5 sm:w-[320px]">
                  <Label htmlFor="onboard-target" className="inline-flex items-center gap-1">
                    {t('targetSourcetype')}
                    <HintTip text={t('targetSourcetypeHint')} />
                  </Label>
                  <Input id="onboard-target" value={target} onChange={(e) => setTarget(e.target.value)}
                    placeholder={source === 'sourcetype' ? sourcetype : 'my_app:access'} className="font-mono" />
                </div>
                {source === 'paste' && (
                  <div role="group" aria-labelledby="onboard-dryrun-index" className="flex w-full flex-col gap-1.5 sm:w-[320px]">
                    <Label id="onboard-dryrun-index" className="text-xs text-muted-foreground">{t('dryrunIndexLabel')}</Label>
                    <IndexCombobox value={index} onChange={(v) => { setIndex(v); setSourcetype('') }}
                      sourcetype={sourcetype} onSourcetypeChange={setSourcetype}
                      placeholder={t('indexPlaceholder')} compact aria-labelledby="onboard-dryrun-index" />
                  </div>
                )}
                {/* 分析完主按钮交给「生成配置」：这一屏只留一个实心按钮。 */}
                <Button variant={analysis ? 'outline' : 'default'} onClick={() => void analyze()}
                  disabled={busy !== '' || (source === 'paste' ? !pasted.trim() : !(index && sourcetype))}>
                  {spin('analyze')}
                  {busy === 'analyze' ? t('analyzing') : t('analyze')}
                </Button>
              </div>
            </FramePanel>
          </Frame>

          {analysis && (
            <>
              <section aria-label={t('analysisTitle')}>
                <MetricGrid cards={cards} className="@3xl:grid-cols-4 @5xl:grid-cols-4" />
              </section>
              <Frame spacing="sm">
                <FrameHeader>
                  <FrameTitle className="text-xs">{t('fieldCandidates')}</FrameTitle>
                </FrameHeader>
                <FramePanel className="flex flex-col gap-3">
                  <div className="flex flex-wrap gap-1.5">
                    {analysis.fields.length === 0 && <span className="text-sm text-muted-foreground">—</span>}
                    {analysis.fields.map((f) => <Badge key={f} variant="outline" className="font-mono">{f}</Badge>)}
                  </div>
                  <pre className="max-h-40 overflow-auto rounded-lg bg-muted/50 px-3 py-2 font-mono text-11 leading-[1.5]">
                    {analysis.sample_lines.join('\n')}
                  </pre>
                  <div className="flex justify-end">
                    <GatedButton gate="write" onClick={() => void generate()} disabled={busy !== ''}>
                      <HugeiconsIcon icon={busy === 'generate' ? Loading03Icon : SparklesIcon} strokeWidth={2}
                        className={cn('size-4', busy === 'generate' && 'animate-spin')} />
                      {busy === 'generate' ? t('generating') : t('generate')}
                    </GatedButton>
                  </div>
                </FramePanel>
              </Frame>
            </>
          )}
        </>
      )}

      {/* ── step 2：配置 ─────────────────────────────────────────────── */}
      {step === 2 && spec && (
        <>
          <Frame spacing="sm">
            <FrameHeader>
              <FrameTitle className="flex items-center gap-2 text-xs">
                {t('specTitle')}
                <Badge variant="outline" className="font-mono">{spec.sourcetype}</Badge>
                {spec.confidence && <Badge variant={spec.confidence === 'high' ? 'success' : spec.confidence === 'low' ? 'warning' : 'secondary'}>{t('specConfidence')} · {spec.confidence}</Badge>}
                {engine === 'agentic' && <span className="font-normal text-muted-foreground">{t('engineAgentic')}</span>}
              </FrameTitle>
              {spec.notes && <FrameDescription>{spec.notes}</FrameDescription>}
            </FrameHeader>
            <FramePanel className="grid gap-4 @3xl:grid-cols-2">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="onboard-props" className="inline-flex items-center gap-1">{t('propsConf')}<HintTip text={t('propsHint')} /></Label>
                <Textarea id="onboard-props" value={props} onChange={(e) => setProps(e.target.value)} rows={16} className="font-mono text-12" spellCheck={false} />
              </div>
              <div className="flex flex-col gap-4">
                <div>
                  <div className="mb-1.5 text-xs font-medium">{t('extractions')}</div>
                  {spec.extractions.length === 0 ? <div className="text-sm text-muted-foreground">—</div> : (
                    <ul className="flex flex-col gap-1.5">
                      {spec.extractions.map((e) => (
                        <li key={e.name} className="rounded-lg bg-muted/50 px-3 py-2 font-mono text-11 leading-[1.5]">
                          <span className="text-muted-foreground">{e.name} → {e.fields.join(', ')}</span>
                          <div className="whitespace-pre-wrap break-all">{e.regex}</div>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                {spec.evals.length > 0 && (
                  <div>
                    <div className="mb-1.5 text-xs font-medium">{t('evals')}</div>
                    <ul className="flex flex-col gap-1">
                      {spec.evals.map((v) => <li key={v.field} className="font-mono text-11">{v.field} = {v.expr}</li>)}
                    </ul>
                  </div>
                )}
                <div>
                  <div className="mb-1.5 text-xs font-medium">{t('cimMapping')}</div>
                  {!spec.cim.model ? <div className="text-sm text-muted-foreground">{t('cimNone')}</div> : (
                    <div className="flex flex-col gap-1.5">
                      <div className="text-xs text-muted-foreground">{t('cimModel')}: <span className="font-mono text-foreground">{spec.cim.model}</span></div>
                      <div className="flex flex-wrap gap-1.5">
                        {Object.entries(spec.cim.mapping).map(([k, v]) => (
                          <Badge key={k} variant="outline" className="font-mono">{v} → {k}</Badge>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
                {hasTransforms && (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="onboard-transforms">{t('transformsConf')}</Label>
                    <Textarea id="onboard-transforms" value={transforms} onChange={(e) => setTransforms(e.target.value)} rows={5} className="font-mono text-12" spellCheck={false} />
                  </div>
                )}
              </div>
            </FramePanel>
          </Frame>

          <div className="flex items-center justify-between">
            <Button variant="outline" onClick={() => setStep(1)}>
              <HugeiconsIcon icon={ArrowLeft01Icon} strokeWidth={2} className="size-4" />{t('back')}
            </Button>
            <div className="flex items-center gap-2">
              {source === 'paste' && (
                <div className="w-[300px]">
                  <IndexCombobox value={index} onChange={(v) => { setIndex(v); setSourcetype('') }}
                    sourcetype={sourcetype} onSourcetypeChange={setSourcetype}
                    placeholder={t('indexPlaceholder')} compact aria-label={t('dryrunIndexLabel')} />
                </div>
              )}
              <Button onClick={() => void dryrun()} disabled={busy !== ''}>
                {spin('dryrun')}
                {busy === 'dryrun' ? t('dryrunning') : t('dryrun')}
                <HugeiconsIcon icon={ArrowRight01Icon} strokeWidth={2} className="size-4" />
              </Button>
            </div>
          </div>
        </>
      )}

      {/* ── step 3：试跑 + 写入 ───────────────────────────────────────── */}
      {step === 3 && coverage && cim && (
        <>
          <Frame spacing="sm">
            <FrameHeader>
              <FrameTitle className="text-xs">{t('coverageTitle')}</FrameTitle>
              <FrameDescription>
                {coverage.total === 0 ? t('coverageEmpty') : t('coverageSummary', {
                  total: coverage.total, covered: coverage.covered, count: coverage.field_count,
                  overall: Math.round(coverage.overall * 100),
                })}
              </FrameDescription>
            </FrameHeader>
            <FramePanel className="p-0">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('colField')}</TableHead>
                    <TableHead className="w-40">{t('colRatio')}</TableHead>
                    <TableHead>{t('colSample')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {coverage.fields.map((f) => (
                    <TableRow key={f.field}>
                      <TableCell className="font-mono text-12">{f.field}</TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 w-20 overflow-hidden rounded-full bg-muted">
                            <div className={cn('h-full', f.ratio >= 0.9 ? 'bg-success' : f.ratio >= 0.5 ? 'bg-warning' : 'bg-destructive')}
                              style={{ width: `${Math.round(f.ratio * 100)}%` }} />
                          </div>
                          <span className="font-mono text-12">{pct(f.ratio)}</span>
                        </div>
                      </TableCell>
                      <TableCell className="max-w-[420px] truncate font-mono text-11 text-muted-foreground">{f.sample || '—'}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </FramePanel>
          </Frame>

          {cim.model && (
            <Alert variant={cim.missing.length ? 'warning' : 'success'}>
              <HugeiconsIcon icon={cim.missing.length ? TriangleAlertIcon : CheckmarkCircle02Icon} strokeWidth={2} className="size-4" />
              <AlertDescription>
                {cim.missing.length
                  ? t(cim.missing.length === 1 ? 'cimMissingOne' : 'cimMissing', { model: cim.model, n: cim.missing.length, fields: cim.missing.join(', ') })
                  : t('cimOk', { model: cim.model })}
              </AlertDescription>
            </Alert>
          )}

          <details className="text-xs text-muted-foreground">
            <summary className="cursor-pointer">{t('dryrunSpl')}</summary>
            <pre className="mt-2 overflow-x-auto rounded-lg bg-muted/50 px-3 py-2 font-mono text-11 leading-[1.5] whitespace-pre-wrap">{spl}</pre>
          </details>

          <Frame spacing="sm">
            <FrameHeader>
              <FrameTitle className="text-xs">{t('applyTitle')}</FrameTitle>
            </FrameHeader>
            <FramePanel className="flex flex-col gap-3">
              <div className="flex flex-wrap items-end gap-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="onboard-app" className="inline-flex items-center gap-1">{t('targetApp')}<HintTip text={t('targetAppHint')} /></Label>
                  <Input id="onboard-app" value={app} onChange={(e) => setApp(e.target.value)} className="w-56 font-mono" />
                </div>
                <GatedButton gate="admin" onClick={() => void apply()} disabled={busy !== '' || !props.trim()}>
                  <HugeiconsIcon icon={busy === 'apply' ? Loading03Icon : UploadCircle01Icon} strokeWidth={2}
                    className={cn('size-4', busy === 'apply' && 'animate-spin')} />
                  {busy === 'apply' ? t('applying') : t('apply')}
                </GatedButton>
                {wroteApp && (
                  <GatedButton gate="admin" variant="outline" onClick={() => setConfirmRollback(true)} disabled={busy !== ''}>
                    <HugeiconsIcon icon={Undo02Icon} strokeWidth={2} className="size-4" />
                    {t('rollback')}
                  </GatedButton>
                )}
                <Button variant="outline" onClick={() => download(`${spec?.sourcetype ?? 'props'}.props.conf`, props)}>
                  <HugeiconsIcon icon={Download04Icon} strokeWidth={2} className="size-4" />
                  {t('download')}
                </Button>
              </div>
              {applied && <p className="text-sm">{applied}</p>}
              {applied && coverage.fields[0] && (
                <p className="font-mono text-11 text-muted-foreground">
                  {t('verifySpl', { index, sourcetype, field: coverage.fields[0].field })}
                </p>
              )}
            </FramePanel>
          </Frame>

          <div>
            <Button variant="outline" onClick={() => setStep(2)}>
              <HugeiconsIcon icon={ArrowLeft01Icon} strokeWidth={2} className="size-4" />{t('back')}
            </Button>
          </div>
        </>
      )}

      <AlertDialog open={confirmRollback} onOpenChange={setConfirmRollback}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('rollbackTitle', { app: wroteApp ?? '' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('rollbackConfirm', { app: wroteApp ?? '' })}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{c('cancel')}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                setConfirmRollback(false)
                void rollback()
              }}
            >
              {t('rollback')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
