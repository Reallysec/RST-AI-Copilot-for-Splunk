// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  AlertCircleIcon,
  CheckIcon,
  CheckmarkCircle02Icon,
  ChevronDownIcon,
  CopyIcon,
  CornerDownLeftIcon,
  Delete02Icon,
  Download01Icon,
  Edit02Icon,
  HistoryIcon,
  LinkSquare02Icon,
  MoreVerticalIcon,
  Loading03Icon,
  PauseIcon,
  PlayIcon,
  RefreshCwIcon,
  Rocket01Icon,
  SaveIcon,
  ShieldAlertIcon,
  SparklesIcon,
} from '@hugeicons/core-free-icons'
import { toast } from 'sonner'
import { api, ruleToStanza, searchAppUrl, type ApiError, type DeployedRule, type DetectionRule, type DetectionRuleResult, type RuleSeverity } from '@/lib/api'
import { useT, translate } from '@/lib/i18n'
import { commonCopy } from '@/locales/common'
import { detectionRuleCopy, type DetectionRuleKey } from '@/locales/detectionRule'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Frame, FrameFooter, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import { PageHeader } from '@/components/shell/page-header'
import { TroubleshootButton } from '@/components/platform/Troubleshoot'
import { GatedButton } from '@/components/gated-button'
import { SeverityBadge } from '@/components/severity-badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { IndexCombobox } from '@/components/IndexCombobox'
import { Badge } from '@/components/reui/badge'
import {
  CodeBlock, CodeBlockContent, CodeBlockCopyButton, CodeBlockHeader, CodeBlockLanguage, CodeBlockTitle,
} from '@/components/reui/code-block/code-block'
import { Item } from '@/components/ui/item'
import { ScrollArea, ScrollBar } from '@/components/ui/scroll-area'
import { cachedDefaultIndex, resolveDefaultIndex } from '@/lib/defaultIndex'
import { Pill } from '@/components/ui/Pill'
import { useHandoff } from '@/lib/handoff'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { MitreHeatmap } from '@/components/detection/MitreHeatmap'
import { cn } from '@/lib/utils'

/* Elastic 版的三档是 Kibana 规则类型（query / threshold / eql）；Splunk 版只有两档：
   核心 scheduled search，或 ES 的 correlation search（出 notable）。 */
type RuleHint = 'auto' | 'scheduled_search' | 'correlation'
type Phase = 'idle' | 'loading' | 'done' | 'error'

// A generated rule kept in the team-shared state store (kind `detection_rule`),
// so a rule crafted once can be reloaded/exported later instead of regenerated.
interface SavedRule {
  id: string
  question: string
  index: string
  created_at: string
  result: DetectionRuleResult
}

const HINT_OPTIONS: { value: RuleHint; key: DetectionRuleKey }[] = [
  { value: 'auto', key: 'ruleTypeAuto' },
  { value: 'scheduled_search', key: 'ruleTypeScheduled' },
  { value: 'correlation', key: 'ruleTypeCorrelation' },
]

const EXAMPLES: { text: DetectionRuleKey; q: DetectionRuleKey; tag: string }[] = [
  { text: 'ex1', q: 'ex1q', tag: 'scheduled_search' },
  { text: 'ex2', q: 'ex2q', tag: 'scheduled_search' },
  { text: 'ex3', q: 'ex3q', tag: 'correlation' },
]

const SEVERITIES: RuleSeverity[] = ['info', 'low', 'medium', 'high', 'critical']

export function DetectionRulePage() {
  const t = useT(detectionRuleCopy)
  // 调查对话框「转成检测规则」的一次性带入（InvestigationDialog.setHandoff）。
  const handoff = useHandoff<{ question?: string; index?: string }>('detection-rule')
  const [index, setIndex] = useState(handoff?.index || cachedDefaultIndex())
  const [sourcetype, setSourcetype] = useState('')
  const [question, setQuestion] = useState(handoff?.question ?? '')
  const [hint, setHint] = useState<RuleHint>('auto')
  const [phase, setPhase] = useState<Phase>('idle')
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [result, setResult] = useState<DetectionRuleResult | null>(null)
  const [resultKey, setResultKey] = useState(0)
  const [savedTick, setSavedTick] = useState(0)
  const [deployTick, setDeployTick] = useState(0)
  const [tab, setTab] = useState<'generate' | 'mitre'>('generate')
  // 从覆盖图点进来的技术：意图直接落进输入框，横幅告诉分析员还缺数据源与阈值。
  const [gap, setGap] = useState<{ id: string; name: string } | null>(null)

  function onPickGap(id: string, name: string) {
    setGap({ id, name })
    setQuestion(t('mitreGapIntent', { id, name }) + '：')
    setResult(null)
    setPhase('idle')
    setTab('generate')
  }

  const canSubmit = !!index.trim() && !!question.trim() && phase !== 'loading'

  useEffect(() => {
    if (!handoff?.index && !cachedDefaultIndex()) {
      void resolveDefaultIndex().then((idx) => setIndex((cur) => cur || idx))
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- one-shot on mount
  }, [])

  async function onGenerate() {
    if (!canSubmit) return
    setPhase('loading')
    setErrorMsg(null)
    setResult(null)
    try {
      const r = await api.detectionRule({
        index: index.trim(),
        sourcetype: sourcetype || undefined,
        question: question.trim(),
        rule_type_hint: hint === 'auto' ? undefined : hint,
      })
      setResult(r)
      setResultKey((k) => k + 1)
      setPhase('done')
    } catch (e) {
      const err = e as ApiError
      setErrorMsg(err.message || err.friendly || t('errGenerate'))
      setPhase('error')
    }
  }

  async function onSaveRule() {
    if (!result?.rule) return
    const id = `${Date.now()}`
    try {
      await api.statePut('detection_rule', id, {
        id,
        question: question.trim(),
        index: index.trim(),
        created_at: new Date().toISOString(),
        result,
      } satisfies SavedRule)
      toast.success(t('okSaved'))
      setSavedTick((n) => n + 1)
    } catch (e) {
      toast.error(e instanceof Error ? `${t('errSave')}: ${e.message}` : t('errSave'))
    }
  }

  function onLoadSaved(rec: SavedRule) {
    setIndex(rec.index)
    setQuestion(rec.question)
    setResult(rec.result)
    setResultKey((k) => k + 1)
    setPhase('done')
    setErrorMsg(null)
  }

  const hasRule = phase === 'done' && result?.rule != null
  const isRefusal = phase === 'done' && result && result.rule == null
  const showEmpty = phase === 'idle' && !result

  return (
    <div className="@container flex w-full flex-col gap-5">
      <PageHeader title={t('title')} />

      <Tabs value={tab} onValueChange={(v) => setTab(v as 'generate' | 'mitre')} className="flex-col gap-5">
        <TabsList>
          <TabsTrigger value="generate">{t('tabGenerate')}</TabsTrigger>
          <TabsTrigger value="mitre">{t('tabMitre')}</TabsTrigger>
        </TabsList>
        <TabsContent value="mitre">
          <MitreHeatmap onPickGap={onPickGap} />
        </TabsContent>
        <TabsContent value="generate" className="flex flex-col gap-5">

      {gap && (
        <Alert variant="info">
          <HugeiconsIcon icon={ShieldAlertIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>
            <span>{t('mitreGapNote', { id: gap.id })}</span>
          </AlertDescription>
        </Alert>
      )}

      {handoff?.question && (
        <Alert variant="info">
          <HugeiconsIcon icon={ShieldAlertIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>
            <span>{t('handoffNote')}</span>
          </AlertDescription>
        </Alert>
      )}

      <section aria-label={t('secIntent')} className="flex flex-col gap-3">
        <InputCard
          index={index}
          sourcetype={sourcetype}
          question={question}
          hint={hint}
          loading={phase === 'loading'}
          canSubmit={canSubmit}
          onIndexChange={(v) => {
            setIndex(v)
            setSourcetype('')
          }}
          onSourcetypeChange={setSourcetype}
          onQuestionChange={setQuestion}
          onHintChange={setHint}
          onSubmit={onGenerate}
          showExamples={showEmpty}
          quiet={hasRule}
        />

        <div className="flex items-center gap-3">
          <SavedRules reloadKey={savedTick} onLoad={onLoadSaved} />
        </div>
      </section>

      {errorMsg && phase === 'error' && (
        <Alert variant="destructive">
          <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
          <AlertDescription>
            <span>{errorMsg}</span>
          </AlertDescription>
        </Alert>
      )}

      {(hasRule || isRefusal) && result && (
        <section aria-label={t('secResult')}>
          {hasRule ? (
            // Keyed per result: loading another saved rule must not keep the
            // previous rule's "Deployed" state.
            <RuleCard key={resultKey} result={result} onSave={onSaveRule} onDeployed={() => setDeployTick((n) => n + 1)} />
          ) : (
            <RefusalCard result={result} />
          )}
        </section>
      )}

      <DeployedRules reloadKey={deployTick} />
        </TabsContent>
      </Tabs>
    </div>
  )
}

/* ---------- Input ---------- */

function InputCard({
  index,
  sourcetype,
  question,
  hint,
  loading,
  canSubmit,
  onIndexChange,
  onSourcetypeChange,
  onQuestionChange,
  onHintChange,
  onSubmit,
  showExamples,
  quiet,
}: {
  index: string
  sourcetype: string
  question: string
  hint: RuleHint
  loading: boolean
  canSubmit: boolean
  onIndexChange: (v: string) => void
  onSourcetypeChange: (v: string) => void
  onQuestionChange: (v: string) => void
  onHintChange: (v: RuleHint) => void
  onSubmit: () => void
  /** 还没生成过任何规则时，在意图输入框下面直接给三条可点的例子。 */
  showExamples: boolean
  /** A rule is on screen: Deploy as draft is the filled action, so Generate goes outline. */
  quiet: boolean
}) {
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const t = useT(detectionRuleCopy)
  const intentId = useId()
  const hintId = useId()
  const indexLabelId = useId()
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      {/* No card title: "Describe the detection" only repeated the intent field's label. */}
      <FramePanel className="space-y-4 py-5 bg-card shadow-none!">
        <div className="space-y-1.5">
          <Label id={indexLabelId}>{t('fieldIndex')}</Label>
          <IndexCombobox
            aria-labelledby={indexLabelId}
            value={index}
            onChange={onIndexChange}
            sourcetype={sourcetype}
            onSourcetypeChange={onSourcetypeChange}
            placeholder="main"
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor={intentId}>{t('fieldIntent')}</Label>
          <Textarea
            id={intentId}
            value={question}
            onChange={(e) => onQuestionChange(e.target.value)}
            placeholder={t('intentPlaceholder')}
            spellCheck={false}
            className="min-h-[120px]"
          />
          {showExamples && (
            <div className="pt-1.5">
              <ExamplesPanel onPick={onQuestionChange} />
            </div>
          )}
        </div>

        {/* Rule type defaults to auto (the model picks), so it waits behind "Advanced". */}
        <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
          <CollapsibleTrigger className="inline-flex items-center gap-1 text-13 text-muted-foreground hover:text-foreground">
            {t('advanced')}
            <HugeiconsIcon icon={ChevronDownIcon} strokeWidth={2} className={cn('size-3.5 transition-transform', advancedOpen && 'rotate-180')} aria-hidden="true" />
          </CollapsibleTrigger>
          <CollapsibleContent className="space-y-1.5 pt-3">
          <Label htmlFor={hintId}>{t('fieldRuleType')}</Label>
          {/* `auto` is a real choice ("let the model decide"), not "unset" — so it
              is a normal option, and Base UI's Select never sees an empty value. */}
          <Select value={hint} onValueChange={(v) => onHintChange(v as RuleHint)}>
            <SelectTrigger id={hintId} className="w-[260px]" aria-label={t('fieldRuleType')}>
              <SelectValue>
                {(v) => {
                  const o = HINT_OPTIONS.find((x) => x.value === v)
                  return o ? t(o.key) : String(v)
                }}
              </SelectValue>
            </SelectTrigger>
            <SelectContent>
              {HINT_OPTIONS.map((o) => (
                <SelectItem key={o.value} value={o.value}>{t(o.key)}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          </CollapsibleContent>
        </Collapsible>

        <div className="flex items-center gap-3 pt-1">
          <GatedButton gate="write" variant={quiet ? 'outline' : 'default'} onClick={onSubmit} disabled={!canSubmit}>
            {loading ? (
              <>
                <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
                {t('generating')}
              </>
            ) : (
              <>
                <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} className="size-4" />
                {t('generate')}
              </>
            )}
          </GatedButton>
        </div>
      </FramePanel>
    </Frame>
  )
}

/* ---------- Examples ---------- */

function ExamplesPanel({ onPick }: { onPick: (q: string) => void }) {
  const t = useT(detectionRuleCopy)
  return (
    <div className="space-y-2">
      <Label className="text-muted-foreground">{t('examples')}</Label>
      <div className="grid gap-2 sm:grid-cols-3">
        {EXAMPLES.map((ex) => (
          <Item
            key={ex.text}
            variant="outline"
            render={<button type="button" />}
            onClick={() => onPick(t(ex.q))}
            className="group/ex h-full flex-col items-start gap-2 text-start hover:bg-accent/50"
          >
            <span className="min-w-0 text-sm/5 text-foreground">{t(ex.text)}</span>
            <span className="flex w-full items-center justify-between">
              <Badge variant="secondary" size="xs" className="font-mono">{ex.tag}</Badge>
              <HugeiconsIcon icon={CornerDownLeftIcon} strokeWidth={2} className="size-4 shrink-0 opacity-40 transition-opacity group-hover/ex:opacity-100" aria-hidden="true" />
            </span>
          </Item>
        ))}
      </div>
    </div>
  )
}

/* ---------- Saved rules (team-shared) ---------- */

function SavedRules({ reloadKey, onLoad }: { reloadKey: number; onLoad: (rec: SavedRule) => void }) {
  const t = useT(detectionRuleCopy)
  const c = useT(commonCopy)
  const [open, setOpen] = useState(false)
  const [rules, setRules] = useState<Array<{ key: string; value: SavedRule }> | null>(null)
  // A failed fetch must NOT render as "还没有保存的规则" — that reads as "your
  // rules were deleted" and offers no retry.
  const [error, setError] = useState<string | null>(null)

  async function load() {
    setError(null)
    try {
      const { items } = await api.stateList<SavedRule>('detection_rule')
      setRules(items.filter((it) => it.value && it.value.result))
    } catch (e) {
      setError(e instanceof Error ? e.message : t('errLoadSaved'))
    }
  }

  async function onDelete(key: string, title: string) {
    if (!window.confirm(t('confirmDelete', { name: title }))) return
    setError(null)
    try {
      await api.stateDelete('detection_rule', key)
      setRules((rs) => (rs ? rs.filter((x) => x.key !== key) : rs))
    } catch (e) {
      setError(e instanceof Error ? e.message : t('errDeleteSaved'))
    }
  }

  useEffect(() => {
    if (reloadKey === 0) return
    // eslint-disable-next-line react-hooks/set-state-in-effect -- drop the stale list before refetching
    setRules(null)
    if (open) void load()
    // eslint-disable-next-line react-hooks/exhaustive-deps -- refetch trigger only
  }, [reloadKey])

  // A hand-rolled dropdown: close it on an outside click or Escape like the
  // other popovers (it used to stay open until the button was clicked again).
  const boxRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const onDown = (e: PointerEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('pointerdown', onDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('pointerdown', onDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [open])

  async function toggle() {
    const next = !open
    setOpen(next)
    if (next && rules === null) void load()
  }

  return (
    <div className="relative" ref={boxRef}>
      <Button variant="outline" size="sm" onClick={toggle}>
        <HugeiconsIcon icon={HistoryIcon} strokeWidth={2} className="size-3.5" />
        {t('savedRules')}
      </Button>
      {open && (
        <div className={cn('absolute left-0 top-full z-30 mt-1.5 max-h-[360px] w-[340px] overflow-auto', 'rounded-lg border bg-popover p-1.5 shadow-md')}>
          {error ? (
            <div className="px-3 py-4 text-center text-xs text-destructive">
              <div className="mb-2">{t('loadFailed', { err: error })}</div>
              <button type="button" onClick={() => void load()} className="underline underline-offset-2 hover:opacity-80">
                {c('retry')}
              </button>
            </div>
          ) : rules === null ? (
            <div className="px-3 py-4 text-center text-xs text-muted-foreground">{c('loading')}…</div>
          ) : rules.length === 0 ? (
            <div className="px-3 py-4 text-center text-xs text-muted-foreground">{t('noSavedRules')}</div>
          ) : (
            rules.map((r) => {
              const name = String(r.value.result?.rule?.name || r.value.question || t('untitled'))
              return (
                <div key={r.key} className="group flex items-center gap-1.5 rounded-md px-1 transition-colors hover:bg-accent">
                  <button
                    type="button"
                    onClick={() => {
                      onLoad(r.value)
                      setOpen(false)
                    }}
                    className="min-w-0 flex-1 rounded-md px-1.5 py-2 text-left"
                  >
                    <div className="truncate text-13 text-foreground">{name}</div>
                    <div className="font-mono text-11 text-muted-foreground">
                      {(r.value.created_at || '').slice(0, 19).replace('T', ' ')} · {r.value.result?.rule_type ?? '?'}
                    </div>
                  </button>
                  <button
                    type="button"
                    aria-label={c('delete')}
                    onClick={() => void onDelete(r.key, name)}
                    className="shrink-0 rounded-md p-1.5 text-muted-foreground opacity-0 transition-opacity hover:text-destructive group-hover:opacity-100"
                  >
                    <HugeiconsIcon icon={Delete02Icon} strokeWidth={2} className="size-3.5" />
                  </button>
                </div>
              )
            })
          )}
        </div>
      )}
    </div>
  )
}

/* ---------- Generated Rule ---------- */

function downloadText(text: string, filename: string, mime: string) {
  const blob = new Blob([text], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a); a.click(); document.body.removeChild(a)
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function RuleCard({ result, onSave, onDeployed }: { result: DetectionRuleResult; onSave: () => void; onDeployed: () => void }) {
  const t = useT(detectionRuleCopy)
  const c2 = useT(commonCopy)
  const rule = result.rule!
  const ruleType = result.rule_type || 'scheduled_search'
  const fullJson = useMemo(() => JSON.stringify(rule, null, 2), [rule])
  const stanza = useMemo(() => ruleToStanza(rule), [rule])
  const [showFull, setShowFull] = useState(false)
  const [deploy, setDeploy] = useState<{ state: 'idle' | 'busy' | 'done' | 'error'; msg: string }>({ state: 'idle', msg: '' })

  async function copyJson() {
    try {
      await navigator.clipboard.writeText(fullJson)
      // Lives in the overflow menu now, which closes on click: confirm with a toast.
      toast.success(c2('copied'))
    } catch {
      // ignore
    }
  }

  // Elastic 版导出 .ndjson 给 Kibana 导入；这里导出 savedsearches.conf stanza —— 放到
  // local/ 下 reload 就是一条禁用状态的 saved search。
  function downloadConf() {
    const name = String(rule.name || 'detection-rule').replace(/[\\/<>:"|?*]+/g, '_').slice(0, 48)
    downloadText(stanza + '\n', `${name}.savedsearches.conf`, 'text/plain;charset=utf-8')
  }

  async function onDeploy() {
    setDeploy({ state: 'busy', msg: '' })
    try {
      const r = await api.deployDetection(rule)
      const msg = t(r.updated ? 'deployedUpdated' : 'deployedOk', { name: r.saved_search })
      setDeploy({ state: 'done', msg: r.notable === 'no_es' ? `${msg} ${t('deployedNoEs')}` : msg })
      onDeployed()
    } catch (e) {
      const err = e as ApiError
      setDeploy({ state: 'error', msg: err.message || err.friendly || t('errDeploy') })
    }
  }

  const mitre = Array.isArray(rule.mitre) ? rule.mitre.map(String) : []
  const meta: { label: string; value: string; mono?: boolean }[] = [
    { label: 'name', value: String(rule.name ?? '—') },
    { label: t('metaCron'), value: String(rule.cron_schedule || '—'), mono: true },
    { label: t('metaWindow'), value: `${rule.earliest || '—'} → ${rule.latest || '—'}`, mono: true },
    { label: t('metaTrigger'), value: String(rule.trigger_condition || '—') },
    { label: t('metaNotable'), value: rule.notable ? 'true' : 'false', mono: true },
  ]

  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <FrameTitle>{t('cardRuleTitle')}</FrameTitle>
        <div className="flex items-center gap-2">
          <Pill tone="blue">{ruleType}</Pill>
          <SeverityBadge severity={rule.severity} />
          <Pill tone={confidenceTone(result.confidence)}>{t('confidence', { level: result.confidence })}</Pill>
        </div>
      </FrameHeader>
      <FramePanel className="space-y-5 py-5 bg-card shadow-none!">
        {result.explanation && (
          <p className="text-sm leading-relaxed text-muted-foreground">{result.explanation}</p>
        )}
        {rule.description && (
          <p className="text-13 leading-relaxed text-foreground">{rule.description}</p>
        )}

        <div className="grid grid-cols-1 gap-x-6 gap-y-2.5 sm:grid-cols-2">
          {meta.map((m) => (
            <Field key={m.label} label={m.label} value={m.value} mono={m.mono} />
          ))}
          <EnabledField />
        </div>

        {mitre.length > 0 && (
          <div className="space-y-1.5">
            <Label className="text-muted-foreground">{t('labelTags')}</Label>
            <div className="flex flex-wrap gap-1.5">
              {mitre.map((m) => (
                <Pill key={m} tone="gray">
                  <code className="font-mono text-11">{m}</code>
                </Pill>
              ))}
            </div>
          </div>
        )}

        {rule.search && (
          <RuleCode value={rule.search} language="spl" title={t('labelSpl')} />
        )}

        <RuleCode value={stanza} language="ini" title={t('labelStanza')} foldable />

        <div className="space-y-1.5">
          <button
            type="button"
            onClick={() => setShowFull((v) => !v)}
            className={cn('inline-flex items-center gap-1 rounded-md px-2 py-1 -ml-2', 'text-13 font-medium text-foreground', 'hover:bg-accent cursor-pointer transition-colors')}
          >
            <HugeiconsIcon icon={ChevronDownIcon} strokeWidth={2} className={cn('size-3.5 transition-transform duration-150', showFull && 'rotate-180')} />
            {t('showFullJson')}
          </button>
          {showFull && <RuleCode value={fullJson} language="json" title={t('showFullJson')} foldable />}
        </div>
      </FramePanel>
      <FrameFooter className="gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <Button variant="outline" size="sm" render={<a href={searchAppUrl(rule.search)} target="_blank" rel="noreferrer" />}>
            <HugeiconsIcon icon={LinkSquare02Icon} strokeWidth={2} className="size-3.5" />
            {t('verifyInSearch')}
          </Button>
          <Button variant="outline" size="sm" onClick={onSave} title={t('saveRuleTitle')}>
            <HugeiconsIcon icon={SaveIcon} strokeWidth={2} className="size-3.5" />
            {t('saveRule')}
          </Button>
          <GatedButton gate="admin" size="sm" onClick={() => void onDeploy()} disabled={deploy.state === 'busy'} title={t('deployDraftTitle')}>
            <HugeiconsIcon
              icon={deploy.state === 'busy' ? Loading03Icon : deploy.state === 'done' ? CheckIcon : Rocket01Icon}
              strokeWidth={2}
              className={cn('size-3.5', deploy.state === 'busy' && 'animate-spin')}
            />
            {t('deployDraft')}
          </GatedButton>
          {/* Copy JSON / Export .conf are hand-off paths, not the next step. */}
          <DropdownMenu>
            <DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" aria-label={t('moreActions')} />}>
              <HugeiconsIcon icon={MoreVerticalIcon} strokeWidth={2} className="size-3.5" aria-hidden="true" />
            </DropdownMenuTrigger>
            <DropdownMenuContent side="bottom" align="end" sideOffset={6} className="w-48">
              <DropdownMenuItem onClick={() => void copyJson()}>
                <HugeiconsIcon icon={CopyIcon} strokeWidth={2} className="size-3.5" />
                {t('copyJson')}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={downloadConf} title={t('exportConfTitle')}>
                <HugeiconsIcon icon={Download01Icon} strokeWidth={2} className="size-3.5" />
                {t('exportConf')}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
        {deploy.msg && (
          <p className={cn('text-12', deploy.state === 'error' ? 'text-destructive' : 'text-muted-foreground')}>{deploy.msg}</p>
        )}
        {/* The old four deploy steps repeated the buttons' own tooltips; the one
            that adds something (stay unscheduled, watch the volume) shows once
            the draft exists, which is when it applies. */}
        {deploy.state === 'done' && <p className="text-12 text-muted-foreground">{t('deployHint')}</p>}
      </FrameFooter>
    </Frame>
  )
}

/* ---------- Deployed rules (Splunk 版独有：本 app 的 saved search) ---------- */

function DeployedRules({ reloadKey }: { reloadKey: number }) {
  const t = useT(detectionRuleCopy)
  const c = useT(commonCopy)
  const [rules, setRules] = useState<DeployedRule[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [editing, setEditing] = useState<string | null>(null)

  function load() {
    setError(null)
    api.listDeployed().then(setRules).catch((e) => setError((e as ApiError).message || (e as ApiError).friendly || String(e)))
  }
  // eslint-disable-next-line react-hooks/set-state-in-effect -- refetch trigger
  useEffect(() => { load() }, [reloadKey])

  async function act(name: string, fn: () => Promise<unknown>) {
    setBusy(name)
    setError(null)
    try {
      await fn()
      setEditing(null)
      load()
    } catch (e) {
      const err = e as ApiError
      setError(err.message || err.friendly || t('errDeployed'))
    } finally {
      setBusy(null)
    }
  }

  // 空列表也画出来：Elastic 版的规则库入口一直在，这里「已部署」也得让人知道有这回事。
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <FrameTitle>{t('deployedTitle')}{rules ? ` · ${rules.length}` : ''}</FrameTitle>
        <Button variant="ghost" size="sm" onClick={load}>
          <HugeiconsIcon icon={RefreshCwIcon} strokeWidth={2} className="size-3.5" />
          {c('refresh')}
        </Button>
      </FrameHeader>
      <FramePanel className="py-2 bg-card shadow-none!">
        {error && (
          <Alert variant="destructive" className="my-2">
            <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
            <AlertDescription><span>{error}</span></AlertDescription>
          </Alert>
        )}
        {rules === null ? (
          <div className="px-1 py-4 text-center text-xs text-muted-foreground">{c('loading')}…</div>
        ) : rules.length === 0 ? (
          <div className="px-1 py-4 text-center text-xs text-muted-foreground">{t('deployedEmpty')}</div>
        ) : (
          <ul className="divide-y">
            {rules.map((r) => (
              <li key={r.name} className="py-2.5">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={cn('size-2 shrink-0 rounded-full', r.enabled ? 'bg-success' : 'bg-muted-foreground/40')}
                      aria-hidden="true"
                    />
                    <span className="truncate text-13 font-medium text-foreground">{r.name}</span>
                    {r.severity && <SeverityBadge severity={r.severity} size="xs" />}
                    <span className="shrink-0 font-mono text-11 text-muted-foreground">{r.enabled ? t('running') : t('paused')}</span>
                    {r.cron_schedule && <span className="hidden shrink-0 font-mono text-11 text-muted-foreground sm:inline">cron {r.cron_schedule}</span>}
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <TroubleshootButton iconOnly target={{ flow: 'alert', savedsearch: r.name }} />
                    <GatedButton gate="admin" variant="ghost" size="icon" className="size-7" title={r.enabled ? t('disable') : t('enable')} aria-label={r.enabled ? t('disable') : t('enable')} disabled={busy === r.name}
                      onClick={() => void act(r.name, () => api.setDeployedState(r.name, !r.enabled))}>
                      <HugeiconsIcon icon={busy === r.name ? Loading03Icon : r.enabled ? PauseIcon : PlayIcon} strokeWidth={2} className={cn('size-3.5', busy === r.name && 'animate-spin')} />
                    </GatedButton>
                    <GatedButton gate="admin" variant="ghost" size="icon" className="size-7" title={c('edit')} aria-label={c('edit')} aria-expanded={editing === r.name} onClick={() => setEditing(editing === r.name ? null : r.name)}>
                      <HugeiconsIcon icon={Edit02Icon} strokeWidth={2} className="size-3.5" />
                    </GatedButton>
                    <GatedButton gate="admin" variant="ghost" size="icon" className="size-7" title={c('delete')} aria-label={c('delete')} disabled={busy === r.name}
                      onClick={() => {
                        if (!window.confirm(t('confirmDeleteDeployed', { name: r.name }))) return
                        void act(r.name, () => api.deleteDeployed(r.name))
                      }}>
                      <HugeiconsIcon icon={Delete02Icon} strokeWidth={2} className="size-3.5 text-destructive" />
                    </GatedButton>
                  </div>
                </div>
                {editing === r.name && (
                  <EditRow rule={r} busy={busy === r.name} onCancel={() => setEditing(null)}
                    onSave={(updated) => void act(r.name, () => api.updateDeployed(updated))} />
                )}
              </li>
            ))}
          </ul>
        )}
      </FramePanel>
    </Frame>
  )
}

function EditRow({ rule, busy, onSave, onCancel }: { rule: DeployedRule; busy: boolean; onSave: (r: DetectionRule) => void; onCancel: () => void }) {
  const t = useT(detectionRuleCopy)
  const c = useT(commonCopy)
  const [search, setSearch] = useState(rule.search)
  // A stored severity the UI has no name for stays unset (and unchanged on
  // save) instead of silently becoming 'low'.
  const known = (SEVERITIES as string[]).includes(rule.severity) ? (rule.severity as RuleSeverity) : ''
  const [severity, setSeverity] = useState<RuleSeverity | ''>(known)
  const [cron, setCron] = useState(rule.cron_schedule)
  const splId = useId()

  const built: DetectionRule = {
    name: rule.name, description: rule.description, search: search.trim(),
    cron_schedule: cron.trim(), earliest: rule.earliest, latest: rule.latest,
    trigger_condition: '', severity: severity as RuleSeverity, mitre: [], notable: false,
  }
  return (
    <div className="mt-2.5 space-y-2 rounded-lg border bg-muted/40 p-3">
      <Label htmlFor={splId} className="text-muted-foreground">{t('editSpl')}</Label>
      <Textarea id={splId} value={search} onChange={(e) => setSearch(e.target.value)} rows={3} spellCheck={false} className="font-mono text-12" />
      <div className="flex flex-wrap items-center gap-2">
        <Select value={severity} onValueChange={(v) => setSeverity(v as RuleSeverity)}>
          <SelectTrigger className="w-[160px]" aria-label={t('editSeverity')}>
            <SelectValue>{(v) => `${t('editSeverity')}: ${String(v || rule.severity || '—')}`}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            {SEVERITIES.map((s) => <SelectItem key={s} value={s}>{s}</SelectItem>)}
          </SelectContent>
        </Select>
        <Input value={cron} onChange={(e) => setCron(e.target.value)} placeholder={t('editCron')} aria-label={t('editCron')} className="min-w-[160px] flex-1 font-mono text-12" />
        {/* Outline: an inline edit beside the page's Generate / Deploy, not the screen's main action. */}
        <Button size="sm" variant="outline" onClick={() => onSave(built)} disabled={busy || !search.trim()}>
          <HugeiconsIcon icon={busy ? Loading03Icon : CheckIcon} strokeWidth={2} className={cn('size-3.5', busy && 'animate-spin')} />
          {c('save')}
        </Button>
        <Button size="sm" variant="ghost" onClick={onCancel}>{c('cancel')}</Button>
      </div>
    </div>
  )
}

/* ---------- Helpers ---------- */

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <span className="font-mono text-xs text-muted-foreground">{label}</span>
      <span className={cn('truncate text-right text-13 text-foreground', mono && 'font-mono text-xs')} title={value}>
        {value}
      </span>
    </div>
  )
}

function EnabledField() {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <span className="font-mono text-xs text-muted-foreground">enableSched</span>
      <span className="inline-flex items-center gap-1.5 font-mono text-xs text-foreground" title={translate(detectionRuleCopy, 'enabledTitle')}>
        <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={2} className="size-3.5 text-success" />
        0
      </span>
    </div>
  )
}

/*
 * SPL / stanza / JSON 用 ReUI CodeBlock：头部标题 + 语言标签 + 复制。SPL 不在
 * shiki 的语言表里，不着色，但标签照样标。
 */
function RuleCode({ value, language, title, foldable }: { value: string; language: string; title: string; foldable?: boolean }) {
  return (
    <CodeBlock code={value} language={language} foldable={foldable} className="w-full min-w-0">
      <CodeBlockHeader>
        <CodeBlockTitle>{title}</CodeBlockTitle>
        <CodeBlockLanguage>{language}</CodeBlockLanguage>
        <div className="ms-auto flex items-center gap-1">
          <CodeBlockCopyButton />
        </div>
      </CodeBlockHeader>
      <ScrollArea className="rounded-(--code-block-radius) **:data-[slot=scroll-area-viewport]:max-h-[calc(24*var(--code-block-line-height)+var(--code-block-padding))] [&>[data-slot=scroll-area-viewport]>div]:block!">
        <CodeBlockContent />
        <ScrollBar orientation="horizontal" />
      </ScrollArea>
    </CodeBlock>
  )
}

function RefusalCard({ result }: { result: DetectionRuleResult }) {
  const t = useT(detectionRuleCopy)
  return (
    <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
      <FrameHeader className="flex-row items-center justify-between gap-4">
        <div className="flex items-center gap-2.5">
          <HugeiconsIcon icon={ShieldAlertIcon} strokeWidth={2} className="size-4 text-destructive" />
          <FrameTitle>{t('refusalTitle')}</FrameTitle>
        </div>
        <Pill tone="sev-medium">{t('confidence', { level: result.confidence })}</Pill>
      </FrameHeader>
      <FramePanel className="space-y-3 py-5 bg-card shadow-none!">
        {result.explanation && <p className="text-sm leading-relaxed text-foreground">{result.explanation}</p>}
        {result.confidence_reason && (
          <p className="text-13 leading-relaxed text-muted-foreground">{result.confidence_reason}</p>
        )}
        <div className="rounded-lg border bg-muted/50 px-3.5 py-2.5">
          <p className="text-13 leading-relaxed text-muted-foreground">
            <strong className="font-medium text-foreground">{t('suggestLabel')}</strong>
            {t('suggestBody')}
          </p>
        </div>
      </FramePanel>
    </Frame>
  )
}

function confidenceTone(c: string) {
  if (c === 'high') return 'sev-info' as const
  if (c === 'medium') return 'gray' as const
  return 'sev-medium' as const
}

