// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useEffect, useRef, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { Loading03Icon, Stethoscope02Icon, TriangleAlertIcon } from '@hugeicons/core-free-icons'

import { api, type ApiError, type TroubleshootFlow, type TroubleshootReport, type TroubleshootTarget } from '@/lib/api'
import { useT } from '@/lib/i18n'
import { platformCopy, type PlatformKey } from '@/locales/platform'
import { CheckRow, VerdictBadge } from '@/components/platform/CheckGroups'
import { IndexCombobox } from '@/components/IndexCombobox'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Frame, FramePanel } from '@/components/reui/frame'
import { Button } from '@/components/ui/button'
import { Field, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Separator } from '@/components/ui/separator'
import { Sheet, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet'
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'

/*
 * 排错：数据没进来 / 告警不触发 / 搜索慢。判定全在后端（copilot_troubleshoot），
 * 不调模型。三个入口共用这里：平台健康的「排错」页签、各处的「排查」按钮（抽屉）、
 * AI 对话（结果随回答一起回来，只用 TroubleshootResult）。
 */

const FLOWS: [TroubleshootFlow, PlatformKey][] = [
  ['data', 'tsFlowData'],
  ['alert', 'tsFlowAlert'],
  ['slow', 'tsFlowSlow'],
]

function useTroubleshoot() {
  const t = useT(platformCopy)
  const [report, setReport] = useState<TroubleshootReport | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // 换了对象再查时，先发的那次可能后到：只认最近一次。
  const seq = useRef(0)

  const run = useCallback(async (target: TroubleshootTarget) => {
    const mine = ++seq.current
    setBusy(true)
    setError(null)
    setReport(null)
    try {
      const r = await api.troubleshoot(target)
      if (mine === seq.current) setReport(r)
    } catch (e) {
      if (mine === seq.current) setError((e as ApiError)?.message || t('tsErr'))
    } finally {
      if (mine === seq.current) setBusy(false)
    }
  }, [t])

  const reset = useCallback(() => {
    seq.current++
    setBusy(false)
    setError(null)
    setReport(null)
  }, [])

  return { report, busy, error, run, reset }
}

/** 结论 + 逐步检查；出问题的那一步展开。 */
export function TroubleshootResult({ report }: { report: TroubleshootReport }) {
  return (
    <div className="flex flex-col gap-3" data-testid="troubleshoot-result" data-verdict={report.verdict}>
      <div className="flex items-start gap-2">
        <VerdictBadge verdict={report.verdict} />
        <p className="min-w-0 text-sm leading-relaxed font-medium">{report.conclusion}</p>
      </div>
      <Frame stacked dense spacing="sm">
        <FramePanel className="p-0!">
          {report.checks.map((c, i) => (
            <div key={c.id}>
              {i > 0 && <Separator />}
              <CheckRow check={c} defaultOpen={c.id === report.culprit} />
            </div>
          ))}
        </FramePanel>
      </Frame>
    </div>
  )
}

function Outcome({ report, busy, error }: { report: TroubleshootReport | null; busy: boolean; error: string | null }) {
  const t = useT(platformCopy)
  return (
    <div aria-live="polite" aria-busy={busy || undefined}>
      {busy && (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
          {t('tsRunning')}
        </div>
      )}
      {error && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {report && <TroubleshootResult report={report} />}
    </div>
  )
}

/** 「排错」页签：选情况、填对象、看结果。 */
export function TroubleshootPanel() {
  const t = useT(platformCopy)
  const [flow, setFlow] = useState<TroubleshootFlow>('data')
  const [index, setIndex] = useState('')
  const [sourcetype, setSourcetype] = useState('')
  const [host, setHost] = useState('')
  const [alertName, setAlertName] = useState('')
  const [slow, setSlow] = useState('')
  const { report, busy, error, run, reset } = useTroubleshoot()

  const target: TroubleshootTarget | null =
    flow === 'data'
      ? index.trim() ? { flow, index: index.trim(), sourcetype, host: host.trim() } : null
      : flow === 'alert'
        ? alertName.trim() ? { flow, savedsearch: alertName.trim() } : null
        // 一个框既收名字也收 SPL：后端先按名字找，找不到再当 SPL。
        : slow.trim() ? { flow, savedsearch: slow.trim(), spl: slow.trim() } : null

  return (
    <div className="flex flex-col gap-5">
      <form
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (target && !busy) void run(target)
        }}
      >
        <ToggleGroup
          variant="outline"
          spacing={0}
          aria-label={t('tabTroubleshoot')}
          value={[flow]}
          onValueChange={(v) => {
            if (!v[0]) return
            setFlow(v[0] as TroubleshootFlow)
            reset()
          }}
        >
          {FLOWS.map(([id, label]) => (
            <ToggleGroupItem key={id} value={id}>{t(label)}</ToggleGroupItem>
          ))}
        </ToggleGroup>

        <div className="flex flex-wrap items-end gap-3">
          {flow === 'data' && (
            <>
              <Field className="w-full sm:w-80">
                <FieldLabel htmlFor="ts-index">{t('tsIndex')}</FieldLabel>
                <IndexCombobox
                  id="ts-index"
                  className="[&>button]:h-8"
                  placeholder={t('tsIndexPick')}
                  value={index}
                  onChange={(v) => { setIndex(v); setSourcetype('') }}
                  sourcetype={sourcetype}
                  onSourcetypeChange={setSourcetype}
                />
              </Field>
              <Field className="w-full sm:w-56">
                <FieldLabel htmlFor="ts-host">{t('tsHost')}</FieldLabel>
                <Input id="ts-host" value={host} onChange={(e) => setHost(e.target.value)} />
              </Field>
            </>
          )}
          {flow === 'alert' && (
            <Field className="w-full sm:w-96">
              <FieldLabel htmlFor="ts-alert">{t('tsAlert')}</FieldLabel>
              <Input id="ts-alert" value={alertName} onChange={(e) => setAlertName(e.target.value)} />
            </Field>
          )}
          {flow === 'slow' && (
            <Field className="w-full sm:w-[36rem]">
              <FieldLabel htmlFor="ts-slow">{t('tsSlow')}</FieldLabel>
              <Input id="ts-slow" value={slow} onChange={(e) => setSlow(e.target.value)} spellCheck={false} />
            </Field>
          )}
          <Button type="submit" disabled={!target || busy}>{t('tsRun')}</Button>
        </div>
      </form>
      <Outcome report={report} busy={busy} error={error} />
    </div>
  )
}

/** 问题出现的地方直接「排查」：抽屉里自动跑，对象已经带好。 */
export function TroubleshootButton({ target, iconOnly = false }: { target: TroubleshootTarget; iconOnly?: boolean }) {
  const t = useT(platformCopy)
  const [open, setOpen] = useState(false)
  const name = target.savedsearch || target.sourcetype || target.index || target.spl || ''
  const label = `${t('tsAction')} ${name}`
  return (
    <>
      {iconOnly ? (
        <Button variant="ghost" size="icon" className="size-7" title={t('tsAction')} aria-label={label} onClick={() => setOpen(true)}>
          <HugeiconsIcon icon={Stethoscope02Icon} strokeWidth={2} className="size-3.5" />
        </Button>
      ) : (
        <Button variant="outline" size="sm" aria-label={label} onClick={() => setOpen(true)}>{t('tsAction')}</Button>
      )}
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" variant="inset" className="flex flex-col gap-0 p-0">
          <SheetHeader className="flex-col items-start gap-1 border-b px-6 pt-5 pb-4 pr-14">
            <span className="text-xs text-muted-foreground">{t(FLOWS.find(([f]) => f === target.flow)![1])}</span>
            <SheetTitle className="line-clamp-2 max-w-full text-base font-semibold break-all">{name}</SheetTitle>
          </SheetHeader>
          <div className="min-h-0 flex-1 overflow-auto px-6 py-5">
            {open && <AutoRun target={target} />}
          </div>
        </SheetContent>
      </Sheet>
    </>
  )
}

function AutoRun({ target }: { target: TroubleshootTarget }) {
  const { report, busy, error, run } = useTroubleshoot()
  // 对象每次渲染都是新字面量，按内容比较，否则会反复重跑。
  const key = JSON.stringify(target)
  useEffect(() => {
    void run(JSON.parse(key) as TroubleshootTarget)
  }, [key, run])
  return <Outcome report={report} busy={busy} error={error} />
}
