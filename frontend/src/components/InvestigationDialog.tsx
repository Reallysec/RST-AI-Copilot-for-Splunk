// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useNavigate } from '@tanstack/react-router'
import { HugeiconsIcon } from '@hugeicons/react'
import { AlertCircleIcon, BellRingIcon, CheckIcon, ChevronDownIcon, ChevronRightIcon, Cancel01Icon, CopyIcon, Download01Icon, FileTextIcon, Loading03Icon, Share01Icon, ShieldCheckIcon, Ticket02Icon } from '@hugeicons/core-free-icons'
import { GatedButton } from '@/components/gated-button'
import { useGate } from '@/lib/gate'
import { api, type ApiError, DEFAULT_REVIEW_STATUSES, type IncidentReport, type InvestigateResponse, type NotableUrgency, type ReviewStatus, type Ticket } from '@/lib/api'
import { Dialog, DialogContent, DialogHeader, DialogFooter, DialogTitle } from '@/components/ui/dialog'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { NavDropdownAction, NavDropdownGeneric } from '@/components/NavDropdown'
import { LabelMono, Pill } from '@/components/ui/Pill'
import { Badge } from '@/components/reui/badge'
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from '@/components/reui/frame'
import {
  Timeline, TimelineContent, TimelineDate, TimelineHeader, TimelineIndicator, TimelineItem,
  TimelineSeparator, TimelineTitle,
} from '@/components/reui/timeline'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { setHandoff } from '@/lib/handoff'
import { invWriteBackNote } from '@/lib/invWriteBackNote'
import {
  getStatusLocal,
  loadStatuses,
  saveStatus,
  statusLabel,
  STATUS_ORDER,
  type TriageStatus,
} from '@/lib/triageStatus'
import { allowOrUpgrade } from '@/lib/entitlements'
import { useT, type Translate } from '@/lib/i18n'
import { cn, formatBytes } from '@/lib/utils'
import { commonCopy } from '@/locales/common'
import { dialogsCopy, esStatusLabel, ES_STATUS_KEY, type DialogsKey } from '@/locales/dialogs'
import { severityLabel } from '@/lib/severity'
import { alertTitle, degradedBody, esComment, traceHeader } from '@/components/investigationTitle'
import { unverifiedValues } from '@/lib/evidenceCheck'
import { SplErrorBadge } from '@/components/spl-error-badge'
import { stripOrdinal } from '@/lib/ordinal'
import { alertTypeLabel, tacticLabel } from '@/lib/analysisFollowUp'

/*
 * InvestigationDialog — DEVELOP workflow color (blue), wider 840px frame.
 * Owns the investigate fetch and the optional incident-report export.
 */

type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'
type Confidence = 'low' | 'medium' | 'high'
type ReportPhase = 'idle' | 'pending' | 'done' | 'error'

/*
 * Elastic 版的调查走 SSE，一路推 stage 标记。admin_external 不能流：这里是一次 POST，
 * 所以清单只有「已提交 → 取证分析中」两格；agentic 引擎跑了几轮工具在结果头上
 * 的「N 轮」药丸里看。要真实进度得给 copilot_investigate 接 copilot_progress
 * （nl2spl 已经这么做了），留给后面。
 */
export interface InvestigateStageEvent {
  type: 'stage'
  key: string
  label: string
  status: 'active' | 'done'
  detail?: string
}

export interface InvestigationDialogProps {
  open: boolean
  onOpenChange: (v: boolean) => void
  alert: Record<string, unknown> | null
  /** `alert` is a chat result row: its turn's SPL (null = unknown). */
  resultSpl?: string | null
  index: string
  windowMinutes?: number
  /* Disposition, delegated to the caller.
   *
   * Left alone, the dialog keyed the mark by `inv:<index>:<subject>` in the
   * triage namespace — a THIRD key space that neither 分诊 (keyed by cluster_id)
   * nor 实时告警 (keyed by alert_id, and a different server kind entirely) ever
   * reads. Marking 已处置 here therefore showed up nowhere, while the surface it
   * was opened from still listed the item as 未处置.
   *
   * A caller that owns a disposition for this subject passes both props; the
   * dialog then reads and writes THAT one. 查询页 (ChatPage) — an arbitrary ES doc with
   * no list behind it — passes neither and keeps the standalone `inv:` key. */
  dispo?: TriageStatus | null
  onDispoChange?: (next: TriageStatus) => void
  /* ES notable ids behind this investigation. Passed only by a caller that
   * knows the box has Enterprise Security (ingest_status.es_installed) —
   * then the dialog offers "write back to ES" (P0-A). */
  notableIds?: string[]
}

export function InvestigationDialog({
  open,
  onOpenChange,
  alert: alertDoc,
  resultSpl,
  index,
  windowMinutes,
  dispo: dispoProp,
  onDispoChange,
  notableIds,
}: InvestigationDialogProps) {
  const t = useT(dialogsCopy)
  const c = useT(commonCopy)
  const feishuGate = useGate('write')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [data, setData] = useState<InvestigateResponse | null>(null)
  const [stages, setStages] = useState<InvestigateStageEvent[]>([])
  const [reqKey, setReqKey] = useState(0)
  // 追问：每次回答都是一份更新后的完整结论，之前的压栈，可以退回去看。
  const [earlier, setEarlier] = useState<InvestigateResponse[]>([])
  const [asking, setAsking] = useState(false)
  const [askError, setAskError] = useState<string | null>(null)
  const runRef = useRef(0) // a late answer must not land on another alert's dialog
  const bodyRef = useRef<HTMLDivElement>(null)
  const [reportPhase, setReportPhase] = useState<ReportPhase>('idle')
  const [reportSize, setReportSize] = useState<number>(0)
  const [reportError, setReportError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const [copyError, setCopyError] = useState<string | null>(null)
  const navigate = useNavigate()
  // 推送结论 (M2) — dispatch to Feishu targets.
  const [notifyState, setNotifyState] = useState<'idle' | 'sending' | 'sent' | 'none' | 'error'>('idle')
  const [notifyMsg, setNotifyMsg] = useState<string | null>(null)
  // Disposition (L2). Owned by the caller when it has a list to keep in sync
  // (see the props doc); otherwise local, keyed by the investigated subject.
  const delegated = !!onDispoChange
  const [localDispo, setLocalDispo] = useState<TriageStatus | null>(null)
  const dispo = delegated ? dispoProp ?? null : localDispo
  // The mark and the ticket belong to the case: a follow-up that reorders the
  // affected assets must not move them to another key.
  const caseData = earlier[0] ?? data
  const dispoKey = caseData ? investigationKey(index, caseData) : null
  // 发送报告到飞书 (cloud doc + group).
  const [feishuState, setFeishuState] = useState<'idle' | 'sending' | 'done' | 'error'>('idle')
  const [feishuMsg, setFeishuMsg] = useState<string | null>(null)
  /* Copy, Export and Feishu share one generated report per conclusion. Each
   * used to call reportIncident again: one more model call and one more
   * duplicate incident record in Analysis Records per click. Keyed by the
   * `data` object, so a new conclusion builds a new report; a failed build is
   * dropped so the next click retries. */
  const reportCache = useRef<{ data: unknown; report: Promise<IncidentReport> } | null>(null)
  // 开工单 (P2)：ServiceNow / Jira。同一份结论开过就锁，页脚显示单号链接。
  const [ticketState, setTicketState] = useState<'idle' | 'sending' | 'done' | 'error'>('idle')
  const [ticket, setTicket] = useState<Ticket | null>(null)
  const [ticketErr, setTicketErr] = useState<string | null>(null)
  const ticketRef = caseData ? 'inv-' + investigationKey(index, caseData) : ''
  useEffect(() => {
    if (!ticketRef) return
    let alive = true
    api.ticketsFor(ticketRef).then((list) => {
      if (alive && list[0]) { setTicket(list[0]); setTicketState('done') }
    }).catch(() => { /* 没配置工单系统也不该打扰调查 */ })
    return () => { alive = false }
  }, [ticketRef])

  useEffect(() => {
    // Always reset to loading first so a re-open / target change never renders the
    // previous alert's result on the first frame. Done unconditionally (even when
    // closed) so the next open starts clean.
    // eslint-disable-next-line react-hooks/set-state-in-effect -- reset when the dialog opens / target changes
    setLoading(true); setError(null); setData(null); setStages([])
    setReportPhase('idle'); setReportSize(0); setReportError(null)
    setNotifyState('idle'); setNotifyMsg(null); setLocalDispo(null)
    setFeishuState('idle'); setFeishuMsg(null)
    reportCache.current = null
    // The ticket belongs to the previous alert's conclusion: clear it, or the footer
    // keeps its number and "Open ticket" stays locked for the new one. ticketsFor
    // fills it again if this conclusion already has a ticket.
    setTicketState('idle'); setTicket(null); setTicketErr(null)
    setCopied(false); setCopyError(null)
    runRef.current += 1
    setEarlier([]); setAsking(false); setAskError(null)
    if (!open || !alertDoc) { setLoading(false); return }
    let alive = true
    setStages([
      { type: 'stage', key: 'submit', label: t('invStageSubmit'), status: 'done' },
      { type: 'stage', key: 'analyze', label: t('invStageAnalyze'), status: 'active' },
    ])
    api
      .investigate({ index, alert: alertDoc, window_minutes: windowMinutes, resultSpl })
      .then((r) => { if (alive) { setData(r); setLoading(false) } })
      .catch((e) => { if (alive) { setError((e as ApiError).message || t('invErrInvestigate')); setLoading(false) } })
    return () => { alive = false }
  }, [open, alertDoc, resultSpl, index, windowMinutes, reqKey, t])

  /** Show another conclusion of the same case: what was sent or exported was the other one. */
  function showConclusion(next: InvestigateResponse, stack: InvestigateResponse[]) {
    setData(next); setEarlier(stack); setAskError(null)
    setReportPhase('idle'); setReportSize(0); setReportError(null)
    setNotifyState('idle'); setNotifyMsg(null)
    setFeishuState('idle'); setFeishuMsg(null)
    setCopied(false); setCopyError(null)
    bodyRef.current?.scrollTo({ top: 0 })
  }

  async function onAsk(question: string) {
    if (!data || asking) return
    const run = runRef.current
    setAsking(true); setAskError(null)
    try {
      const next = await api.investigateFollowup(data, question)
      if (run === runRef.current) showConclusion(next, [...earlier, data])
    } catch (e) {
      if (run === runRef.current) setAskError((e as ApiError).message || t('invErrFollowup'))
    } finally {
      if (run === runRef.current) setAsking(false)
    }
  }

  // Load any existing team disposition for the investigated subject. Skipped
  // when the caller owns it — its value is already the authoritative one.
  useEffect(() => {
    if (delegated || !dispoKey) return
    // eslint-disable-next-line react-hooks/set-state-in-effect -- sync from the local status cache when the subject changes
    setLocalDispo(getStatusLocal(dispoKey)) // instant paint from local cache
    void loadStatuses().then((all) => { if (all[dispoKey]) setLocalDispo(all[dispoKey]) })
  }, [delegated, dispoKey])

  function onToDetectionRule() {
    if (!data) return
    // Seed the detection-rule copilot with the confirmed threat so the analyst
    // gets a detection rule (scheduled search) to catch it next time.
    const subject = data.affected_assets?.[0]
    const subjectHint = subject
      ? t('invSubjectHint', { type: subject.type, id: subject.id })
      : ''
    setHandoff('detection-rule', {
      question: t('invDetectionQuestion', {
        alertType: alertTypeLabel(data.alert_type ?? ''),
        subjectHint,
        summary: data.summary ?? '',
      }).trim(),
      index,
    })
    onOpenChange(false)
    navigate({ to: '/detection-rules' })
  }

  async function onNotify() {
    if (!data) return
    setNotifyState('sending'); setNotifyMsg(null)
    try {
      const r = await api.investigateNotify(data as unknown as Record<string, unknown>)
      if (r.dispatched > 0) {
        setNotifyState('sent'); setNotifyMsg(t(r.dispatched === 1 ? 'invNotifyPushedOne' : 'invNotifyPushed', { n: r.dispatched }))
      } else {
        setNotifyState('none')
        setNotifyMsg(t('invNotifyNoChannel'))
      }
    } catch (e) {
      setNotifyState('error')
      setNotifyMsg((e as ApiError).message || t('invNotifyFailed'))
    }
  }

  function onChangeDispo(next: TriageStatus) {
    const prev = dispo
    if (delegated) {
      onDispoChange!(next)
    } else {
      if (!dispoKey) return
      setLocalDispo(next)
      void saveStatus(dispoKey, next)
    }
    // 升级 → 询问是否推送值班；复用「推送结论」派发（同一飞书渠道）。
    if (next === 'escalated' && prev !== 'escalated' && notifyState !== 'sending' && notifyState !== 'sent') {
      if (window.confirm(t('invConfirmEscalate'))) void onNotify()
    }
  }

  function buildReport(): Promise<IncidentReport> {
    const cached = reportCache.current
    if (cached && cached.data === data) return cached.report
    const report = api.reportIncident({
      alert: alertDoc ?? undefined,
      investigation: data as unknown as Record<string, unknown>,
    })
    const entry = { data, report }
    reportCache.current = entry
    report.catch(() => { if (reportCache.current === entry) reportCache.current = null })
    return report
  }

  async function onSendReportToFeishu() {
    if (!data || !alertDoc) return
    if (!allowOrUpgrade('incident_report')) return
    setFeishuState('sending'); setFeishuMsg(null)
    try {
      const r = await buildReport()
      // One composed action: create the shareable doc AND announce its link to
      // the group (the backend puts doc_url inside the group card), so the two
      // halves read as a single "publish the report" intent rather than two
      // separate noises. Re-click is guarded below (button locks after success).
      const res = await api.reportToFeishu({
        title: t('invReportTitle', { alertType: alertTypeLabel(data.alert_type ?? '') }).trim(),
        markdown: r.markdown ?? '',
        severity: data.severity,
      })
      const parts: string[] = []
      if (res.doc_url) parts.push(t('invFeishuDoc', { url: res.doc_url }))
      if (res.dispatched > 0) parts.push(t(res.dispatched === 1 ? 'invFeishuAnnouncedOne' : 'invFeishuAnnounced', { n: res.dispatched }))
      if (res.errors?.length) parts.push(res.errors.join('；'))
      // Nothing created and nothing announced is a failure, not "sent": leave
      // the item clickable so it can be retried.
      const delivered = !!res.doc_url || res.dispatched > 0
      setFeishuMsg(parts.join(' · ') || t(delivered ? 'invFeishuSubmitted' : 'invFeishuFailed'))
      setFeishuState(delivered ? 'done' : 'error')
    } catch (e) {
      setFeishuMsg((e as ApiError).message || t('invFeishuFailed'))
      setFeishuState('error')
    }
  }

  async function onCreateTicket() {
    if (!data || !alertDoc) return
    if (!allowOrUpgrade('ticketing')) return
    setTicketState('sending'); setTicketErr(null)
    try {
      const tk = await api.investigateCreateTicket({
        investigation: data as unknown as Record<string, unknown>,
        alert: alertDoc,
        ref: ticketRef,
        links: { Copilot: window.location.href },
      })
      setTicket(tk); setTicketState('done')
    } catch (e) {
      const ex = e as ApiError
      setTicketErr(ex.message || t('invTicketFailed')); setTicketState('error')
    }
  }

  async function onExportReport() {
    if (!data || !alertDoc) return
    if (!allowOrUpgrade('incident_report')) return
    setReportPhase('pending'); setReportError(null)
    try {
      const r = await buildReport()
      const md = r.markdown ?? ''
      const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
      const safeType = (data.alert_type || 'incident').replace(/[^a-zA-Z0-9-_]+/g, '-')
      a.href = url
      a.download = `incident-report-${safeType}-${ts}.md`
      document.body.appendChild(a); a.click(); document.body.removeChild(a)
      URL.revokeObjectURL(url)
      setReportSize(blob.size); setReportPhase('done')
    } catch (e) {
      const err = e as ApiError
      setReportError(err.message || t('invErrExport'))
      setReportPhase('error')
    }
  }

  async function onCopyReport() {
    if (!data || !alertDoc) return
    if (!allowOrUpgrade('incident_report')) return
    setCopyError(null)
    try {
      const r = await buildReport()
      if (!navigator.clipboard?.writeText) throw new Error(t('clipboardUnsupported'))
      await navigator.clipboard.writeText(r.markdown ?? '')
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch (e) {
      const err = e as ApiError
      setCopyError(err.message || t('copyFailed'))
      setTimeout(() => setCopyError(null), 3000)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex flex-col gap-0 overflow-hidden p-0 sm:max-w-[840px] max-h-[86vh]">
        <DialogHeader className="flex-row items-start justify-between gap-4 border-b px-6 pt-5 pb-4">
          <div className="flex flex-col gap-1">
            <span className="label-mono">{t('invTitle')}</span>
            {/* 模型没给 alert_type 时后端兜的是字符串 "unknown"，于是弹窗标题就是
                大写的 unknown —— 而这条告警叫什么我们本来就知道（规则名就在传进来
                的 alertDoc 里）。实测过一次：ES 里查不到对应原始事件时模型会略过
                alert_type，标题直接变成 unknown。 */}
            <DialogTitle className="text-base font-semibold">
              {alertTitle(data?.alert_type, alertDoc)}
            </DialogTitle>
          </div>
          <div className="flex shrink-0 items-center gap-2 pt-1 pr-8">{
            <>
              {data?.severity && <Pill tone={sevTone(data.severity)}>{severityLabel(data.severity)}</Pill>}
              {data?.is_likely_false_positive && <Pill tone="sev-high">{t('invLikelyFp')}</Pill>}
              {data?.confidence && (
                <Pill tone={confTone(data.confidence)}>
                  <span className="label-mono mr-1 opacity-70">{t('confidence')}</span>
                  {data.confidence}
                </Pill>
              )}
              {data?.agentic && (
                <Pill tone="sev-info">
                  <span className="label-mono mr-1 opacity-70">{t('invAgenticRounds')}</span>
                  {t(data.agentic_steps === 1 ? 'invRoundsOne' : 'invRounds', { n: data.agentic_steps ?? 0 })}
                </Pill>
              )}
              {!!data?.evidence_check?.unverified && (
                <Pill tone="sev-medium">{t('invUnverifiedCount', { n: data.evidence_check.unverified })}</Pill>
              )}
            </>
          }</div>
        </DialogHeader>
        <div ref={bodyRef} className="flex-1 min-h-0 space-y-4 overflow-auto px-6 py-5">
          {loading && <LoadingBlock stages={stages} />}
          {error && (
            <ErrorBlock
              message={error}
              onRetry={() => { setError(null); setReqKey((n) => n + 1) }}
            />
          )}
          {!loading && !error && data && (
            <>
              {data.followup_question && earlier.length > 0 && (
                <div className="flex items-start justify-between gap-3">
                  <p className="min-w-0 text-13 leading-[1.55] break-words text-fg-muted">
                    {t('invFollowupAsked', { q: data.followup_question })}
                  </p>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="shrink-0"
                    disabled={asking}
                    onClick={() => showConclusion(earlier[earlier.length - 1], earlier.slice(0, -1))}
                  >
                    {t('invFollowupBack')}
                  </Button>
                </div>
              )}
              <InvestigationContent data={data} />
              <FollowupBox
                key={earlier.length}
                asking={asking}
                error={askError}
                hint={t(data.agentic ? 'invFollowupHintAgentic' : 'invFollowupHintSingle')}
                onAsk={(q) => void onAsk(q)}
              />
              <InvestigationNextSteps
                dispo={dispo}
                onChangeDispo={onChangeDispo}
                onToDetectionRule={onToDetectionRule}
                onNotify={onNotify}
                notifyState={notifyState}
                notifyMsg={notifyMsg}
              />
              {notableIds && notableIds.length > 0 && <EsWriteBack ids={notableIds} data={data} />}
            </>
          )}
        </div>
        <DialogFooter className="mx-0 mb-0 px-6 py-4">
          {reportPhase === 'pending' && (
            <span className="mr-auto text-12 text-fg-muted">{t('invGeneratingReport')}</span>
          )}
          {reportPhase === 'done' && (
            <span className="mr-auto text-12 text-success-foreground">
              {t('invDownloaded', { size: formatBytes(reportSize) })}
            </span>
          )}
          {reportPhase === 'error' && reportError && (
            <span className="mr-auto truncate text-12 text-destructive">{reportError}</span>
          )}
          {copyError && (
            <span className="mr-auto truncate text-12 text-destructive">{copyError}</span>
          )}
          {feishuMsg && !copyError && (
            <span
              className={cn('mr-auto truncate text-12', feishuState === 'error' ? 'text-destructive' : 'text-fg-muted')}
              title={feishuMsg}
            >
              {feishuMsg}
            </span>
          )}
          {ticketState === 'error' && ticketErr && (
            <span className="mr-auto truncate text-12 text-destructive" title={ticketErr}>{ticketErr}</span>
          )}
          {ticket && (
            <a
              href={ticket.url || undefined}
              target="_blank"
              rel="noreferrer"
              className="mr-auto inline-flex items-center gap-1 truncate text-12 text-success-foreground underline-offset-2 hover:underline"
              data-testid="inv-ticket-link"
            >
              <HugeiconsIcon icon={Ticket02Icon} strokeWidth={2} className="size-3.5" />
              {t('invTicketLinked', { key: ticket.key })}
            </a>
          )}
          <Button variant="outline" onClick={() => onOpenChange(false)}>{c('close')}</Button>
          <NavDropdownGeneric
            align="end"
            trigger={
              // Outline: the dialog's main task is the disposition (a segmented
              // choice in the body), so no footer action claims the filled style.
              <Button variant="outline" className="rounded-full" disabled={!data || reportPhase === 'pending'}>
                {reportPhase === 'pending' || feishuState === 'sending' ? (
                  <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3.5 animate-spin" />
                ) : (
                  <HugeiconsIcon icon={Share01Icon} strokeWidth={2} className="size-3.5" />
                )}
                {t('exportShare')}
                <HugeiconsIcon icon={ChevronDownIcon} strokeWidth={2} className="size-3.5 opacity-70" />
              </Button>
            }
          >
            <NavDropdownAction
              onSelect={onCopyReport}
              disabled={!data || reportPhase === 'pending'}
              icon={copied ? <HugeiconsIcon icon={CheckIcon} strokeWidth={2} className="size-4" /> : <HugeiconsIcon icon={CopyIcon} strokeWidth={2} className="size-4" />}
              label={copied ? t('copied') : t('copyMarkdown')}
            />
            <NavDropdownAction
              onSelect={onExportReport}
              disabled={!data || reportPhase === 'pending'}
              icon={reportPhase === 'pending' ? <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" /> : <HugeiconsIcon icon={Download01Icon} strokeWidth={2} className="size-4" />}
              label={t('invExportReport')}
            />
            <NavDropdownAction
              onSelect={onSendReportToFeishu}
              disabled={!data || !feishuGate.allowed || feishuState === 'sending' || feishuState === 'done'}
              icon={
                feishuState === 'sending' ? <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
                  : feishuState === 'done' ? <HugeiconsIcon icon={CheckIcon} strokeWidth={2} className="size-4" />
                  : <HugeiconsIcon icon={FileTextIcon} strokeWidth={2} className="size-4" />
              }
              label={feishuState === 'done' ? t('sentToFeishu') : t('sendToFeishu')}
              hint={feishuGate.allowed ? t('feishuHint') : feishuGate.reason}
            />
            <NavDropdownAction
              onSelect={onCreateTicket}
              disabled={!data || !feishuGate.allowed || ticketState === 'sending' || ticketState === 'done'}
              icon={
                ticketState === 'sending' ? <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />
                  : ticketState === 'done' ? <HugeiconsIcon icon={CheckIcon} strokeWidth={2} className="size-4" />
                  : <HugeiconsIcon icon={Ticket02Icon} strokeWidth={2} className="size-4" />
              }
              label={ticketState === 'done' && ticket ? t('invTicketOpened', { key: ticket.key }) : t('invOpenTicket')}
              hint={feishuGate.allowed ? t('invTicketHint') : feishuGate.reason}
            />
          </NavDropdownGeneric>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/* P0-A: land the verdict on the ES notable itself, so Incident Review stops
 * showing it as New after the analyst has already decided. Status is the ES
 * five-step ladder; urgency follows the model's severity; the comment is the
 * summary + top actions — what a human would have typed. */
const SEVERITY_TO_URGENCY: Record<string, NotableUrgency> = {
  info: 'informational', low: 'low', medium: 'medium', high: 'high', critical: 'critical',
}

function EsWriteBack({ ids, data }: { ids: string[]; data: InvestigateResponse }) {
  const t = useT(dialogsCopy)
  const [statuses, setStatuses] = useState<ReviewStatus[]>(DEFAULT_REVIEW_STATUSES)
  const [status, setStatus] = useState(data.is_likely_false_positive ? '5' : '2')   // Closed / In Progress
  const [state, setState] = useState<'idle' | 'sending' | 'done' | 'error'>('idle')
  const [msg, setMsg] = useState<string | null>(null)
  useEffect(() => {
    let live = true
    api.notableStatuses().then((s) => live && setStatuses(s)).catch(() => {})   // defaults stay
    return () => { live = false }
  }, [])
  const write = async () => {
    if (!allowOrUpgrade('es_incident_writeback')) return
    setState('sending'); setMsg(null)
    try {
      const req = {
        status, urgency: SEVERITY_TO_URGENCY[data.severity] ?? 'medium',
        comment: esComment(t('invEsCommentPrefix'), data),
      }
      const r = await api.notableUpdate({ ...req, event_ids: ids })
      let count = r.count
      // ES has it resolved / closed and this status would reopen it: held back
      // by the backend until the analyst confirms.
      let declined = 0
      if (r.reopen_ids.length > 0) {
        if (window.confirm(t(r.reopen_ids.length === 1 ? 'invEsConfirmReopenOne' : 'invEsConfirmReopen', { n: r.reopen_ids.length }))) {
          count += (await api.notableUpdate({ ...req, event_ids: r.reopen_ids, allow_reopen: true })).count
        } else {
          declined = r.reopen_ids.length
        }
      }
      setState('done')
      setMsg(invWriteBackNote(t, count, r.invalid, declined))
    } catch (e) {
      setState('error'); setMsg((e as ApiError).message)
    }
  }
  return (
    <section className="mt-3 space-y-3 rounded-xl bg-accent px-4 py-3.5 [box-shadow:var(--shadow-ring-light)]">
      <div>
        <div className="flex items-center gap-1.5">
          <LabelMono>{t('invEsTitle')}</LabelMono>
        </div>
        <p className="mt-1 text-12 text-fg-muted">{t('invEsHint')}</p>
      </div>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-2">
        <span className="text-12 text-fg-muted">{t('invEsStatus')}</span>
        {statuses.map((s) => (
          <button
            key={s.id}
            type="button"
            onClick={() => setStatus(s.id)}
            aria-pressed={status === s.id}
            className={cn(
              'rounded-full px-2.5 py-1 text-12 transition-colors',
              status === s.id
                ? 'bg-foreground font-semibold text-primary-foreground'
                : 'font-medium text-muted-foreground [box-shadow:var(--shadow-ring-light)] hover:text-foreground',
            )}
          >
            {esStatusLabel(s.id, s.label)}
          </button>
        ))}
        <GatedButton
          gate="write"
          variant="outline" className="rounded-full" size="sm"
          onClick={() => void write()}
          disabled={state === 'sending' || state === 'done'}
        >
          {state === 'sending' ? <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3.5 animate-spin" />
            : state === 'done' ? <HugeiconsIcon icon={CheckIcon} strokeWidth={2} className="size-3.5" />
            : <HugeiconsIcon icon={ShieldCheckIcon} strokeWidth={2} className="size-3.5" />}
          {t('invEsWrite')}
        </GatedButton>
        {msg && <span className={cn('text-12', state === 'error' ? 'text-destructive' : 'text-success-foreground')}>{msg}</span>}
      </div>
      {!ES_STATUS_KEY[status] && <p className="text-12 text-fg-muted">{t('invEsCustomHint')}</p>}
    </section>
  )
}

/** Stable disposition/handoff key for an investigated subject: the primary
 * affected asset if the model named one, else the alert type. Same entity →
 * same key, so a mark here reconciles with the triage board. */
function investigationKey(index: string, data: InvestigateResponse): string {
  const a = data.affected_assets?.[0]
  const subject = a ? `${a.type}:${a.id}` : data.alert_type || 'unknown'
  return `inv:${index}:${subject}`
}

/* The exits the investigation dialog was missing (audit M2/L2): mark a
 * disposition (team-shared), turn the confirmed threat into a detection rule,
 * or push the conclusion to the team — so 调查 → 报告 is no longer a dead-end. */
function InvestigationNextSteps({
  dispo,
  onChangeDispo,
  onToDetectionRule,
  onNotify,
  notifyState,
  notifyMsg,
}: {
  dispo: TriageStatus | null
  onChangeDispo: (s: TriageStatus) => void
  onToDetectionRule: () => void
  onNotify: () => void
  notifyState: 'idle' | 'sending' | 'sent' | 'none' | 'error'
  notifyMsg: string | null
}) {
  const t = useT(dialogsCopy)

  return (
    <section className="mt-6 space-y-3 rounded-xl bg-accent px-4 py-3.5 [box-shadow:var(--shadow-ring-light)]">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-2">
        <LabelMono>{t('invDisposition')}</LabelMono>
        {STATUS_ORDER.map((s) => {
          const on = dispo === s
          return (
            <button
              key={s}
              type="button"
              onClick={() => onChangeDispo(s)}
              aria-pressed={on}
              className={cn(
                'rounded-full px-2.5 py-1 text-12 transition-colors',
                on
                  ? 'bg-foreground font-semibold text-primary-foreground'
                  : 'font-medium text-muted-foreground [box-shadow:var(--shadow-ring-light)] hover:text-foreground',
              )}
            >
              {statusLabel(s)}
            </button>
          )
        })}
      </div>
      <div className="flex flex-wrap items-center gap-2 [box-shadow:0_1px_0_var(--color-line)_inset] pt-3">
        <Button variant="outline" className="rounded-full" size="sm" onClick={onToDetectionRule} title={t('invToDetectionRuleTitle')}>
          <HugeiconsIcon icon={ShieldCheckIcon} strokeWidth={2} className="size-3.5 text-preview" />
          {t('invToDetectionRule')}
        </Button>
        <GatedButton
          gate="write"
          variant="outline" className="rounded-full"
          size="sm"
          onClick={onNotify}
          disabled={notifyState === 'sending' || notifyState === 'sent'}
          title={t('invNotifyTitle')}
        >
          {notifyState === 'sending' ? <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3.5 animate-spin" /> : <HugeiconsIcon icon={BellRingIcon} strokeWidth={2} className="size-3.5" />}
          {notifyState === 'sent' ? t('invNotified') : t('invNotify')}
        </GatedButton>
        {notifyMsg && (
          <span
            className={cn(
              'text-12',
              notifyState === 'sent' ? 'text-success-foreground'
                : notifyState === 'error' ? 'text-destructive'
                : 'text-fg-muted',
            )}
          >
            {notifyMsg}
          </span>
        )}
      </div>
    </section>
  )
}

function FollowupBox({ asking, error, hint, onAsk }: {
  asking: boolean
  error: string | null
  hint: string
  onAsk: (question: string) => void
}) {
  const t = useT(dialogsCopy)
  const gate = useGate('write')
  const [question, setQuestion] = useState('')
  const ready = question.trim().length > 0 && !asking && gate.allowed
  return (
    <form
      className="space-y-2"
      onSubmit={(e) => { e.preventDefault(); if (ready) onAsk(question.trim()) }}
    >
      <label htmlFor="inv-followup"><LabelMono>{t('invFollowupLabel')}</LabelMono></label>
      <Textarea
        id="inv-followup"
        value={question}
        maxLength={2000}
        rows={2}
        disabled={asking}
        placeholder={t('invFollowupPlaceholder')}
        aria-describedby="inv-followup-hint"
        onChange={(e) => setQuestion(e.target.value)}
        onKeyDown={(e) => {
          // Enter sends, Shift+Enter breaks the line; an IME's Enter only picks a word.
          if (e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing) return
          e.preventDefault()
          if (ready) onAsk(question.trim())
        }}
      />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span id="inv-followup-hint" className="text-12 text-fg-muted">{hint}</span>
        <GatedButton gate="write" type="submit" size="sm" variant="outline" className="rounded-full" disabled={!ready}>
          {asking && <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3.5 animate-spin" />}
          {t(asking ? 'invFollowupAsking' : 'invFollowupSend')}
        </GatedButton>
      </div>
      {error && <p role="alert" className="text-12 break-words text-destructive">{error}</p>}
    </form>
  )
}

export function InvestigationContent({ data }: { data: InvestigateResponse }) {
  const t = useT(dialogsCopy)
  const sources = retrievalSources(t, data)
  return (
    <div className="space-y-6">
      {data.degraded && <DegradedBanner body={degradedBody(data)} />}

      {data.summary && (
        <p className="text-16 text-foreground" style={{ lineHeight: 1.6 }}>
          {data.summary}
          <UnverifiedBadge values={unverifiedValues(data.evidence_check, 'summary', 0)} />
        </p>
      )}

      {data.is_likely_false_positive && data.false_positive_reason && (
        <Section title={t('invSecFp')}>
          <div className={cn('rounded-lg bg-accent px-4 py-3', '[box-shadow:var(--shadow-ring-light)]')}>
            <p className="text-14 leading-[1.55] text-fg-strong">
              {data.false_positive_reason}
              <UnverifiedBadge values={unverifiedValues(data.evidence_check, 'false_positive_reason', 0)} />
            </p>
          </div>
        </Section>
      )}

      {data.timeline?.length > 0 && (
        <Section title={t('invSecTimeline')}>
          {/* 事件时间线：竖线 + 圆点 + 等宽时间 + 事件。 */}
          <Timeline defaultValue={data.timeline.length}>
            {data.timeline.map((ev, i) => (
              <TimelineItem key={i} step={i + 1} className="group-data-[orientation=vertical]/timeline:not-last:pb-4">
                <TimelineHeader>
                  <TimelineSeparator className="bg-border group-data-[orientation=vertical]/timeline:h-[calc(100%-1rem-0.5rem)] group-data-[orientation=vertical]/timeline:translate-y-5" />
                  <TimelineDate className="font-mono text-12 text-muted-foreground">{ev.time}</TimelineDate>
                  <TimelineIndicator className="size-2.5 border-none bg-primary group-data-[orientation=vertical]/timeline:-left-6 group-data-[orientation=vertical]/timeline:top-1.5" />
                </TimelineHeader>
                <TimelineContent className="text-14 leading-[1.55] text-foreground">
                  {ev.event}
                  <UnverifiedBadge values={unverifiedValues(data.evidence_check, 'timeline', i)} />
                </TimelineContent>
              </TimelineItem>
            ))}
          </Timeline>
        </Section>
      )}

      {data.attack_chain?.length > 0 && (
        <Section title={t('invSecKillChain')}>
          <ul className="space-y-2">
            {data.attack_chain.map((step, i) => (
              <li key={i} className="flex items-start gap-2 text-14 leading-[1.55]">
                <span className="mt-[7px] block size-1.5 shrink-0 rounded-full bg-info" aria-hidden="true" />
                <span>
                  <span className="font-medium text-develop">{tacticLabel(step.phase ?? '')}</span>
                  {step.evidence && <><span className="text-fg-faint"> · </span><span className="text-fg-strong">{step.evidence}</span></>}
                  <UnverifiedBadge values={unverifiedValues(data.evidence_check, 'attack_chain', i)} />
                </span>
              </li>
            ))}
          </ul>
        </Section>
      )}

      {data.mitre_techniques?.length > 0 && (
        <Section title="MITRE ATT&CK">
          <div className={cn('overflow-hidden rounded-lg bg-card', '[box-shadow:var(--shadow-ring-light)]')}>
            <table className="w-full text-left">
              <thead>
                <tr className="[box-shadow:0_1px_0_var(--color-line)_inset]">
                  <th scope="col" className="px-3 py-2 align-middle"><LabelMono>ID</LabelMono></th>
                  <th scope="col" className="px-3 py-2 align-middle"><LabelMono>{t('invColTechnique')}</LabelMono></th>
                  <th scope="col" className="px-3 py-2 align-middle"><LabelMono>{t('invColEvidence')}</LabelMono></th>
                </tr>
              </thead>
              <tbody>
                {data.mitre_techniques.map((m, i) => (
                  <tr key={`${m.id}-${i}`} className={cn('align-top', i > 0 && '[box-shadow:0_1px_0_var(--color-line)_inset]')}>
                    <td className="px-3 py-2"><Pill tone="gray"><code className="font-mono text-11">{m.id}</code></Pill></td>
                    <td className="px-3 py-2 text-13 text-foreground">{m.name}</td>
                    <td className="px-3 py-2 text-13 leading-[1.5] text-fg-muted">
                      {m.evidence}
                      <UnverifiedBadge values={unverifiedValues(data.evidence_check, 'mitre_techniques', i)} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Section>
      )}

      {data.affected_assets?.length > 0 && (
        <Section title={t('invSecAssets')}>
          <div className="flex flex-wrap gap-1.5">
            {data.affected_assets.map((a, i) => (
              <span key={`${a.type}-${a.id}-${i}`} className="inline-flex items-center">
                <Pill tone="gray">
                  <code className="font-mono text-11">{a.type}:{a.id}</code>
                </Pill>
                <UnverifiedBadge values={unverifiedValues(data.evidence_check, 'affected_assets', i)} />
              </span>
            ))}
          </div>
        </Section>
      )}

      {data.recommended_actions?.length > 0 && (
        <Section title={t('invSecRecommendation')}>
          <ol className="space-y-1.5">
            {data.recommended_actions.map((s, i) => (
              <li key={i} className="flex items-start gap-3 text-14 leading-[1.55] text-foreground">
                <span className="mt-[1px] inline-flex size-5 shrink-0 items-center justify-center rounded-full bg-secondary font-mono text-11 text-fg-muted">{i + 1}</span>
                <span>{stripOrdinal(s)}</span>
                <UnverifiedBadge values={unverifiedValues(data.evidence_check, 'recommended_actions', i)} />
                <SplErrorBadge items={data.spl_check?.[String(i)]} />
              </li>
            ))}
          </ol>
        </Section>
      )}

      {/* 检索了多少上下文 / 知识库：有工具轨迹时写进轨迹卡头，没有时单独一行收尾。 */}
      {data.agentic && data.tool_trace && data.tool_trace.length > 0 ? (
        <TraceSection trace={data.tool_trace} total={data.agentic_steps} sources={sources} />
      ) : (
        sources && <p className="font-mono text-11 text-muted-foreground">{sources}</p>
      )}
    </div>
  )
}

/** 「上下文 N 条 · 知识库 M 篇 · 历史调查 K 次」；都没有时返回空串。 */
function retrievalSources(t: Translate<DialogsKey>, data: InvestigateResponse): string {
  const parts: string[] = []
  if (typeof data.context_count === 'number') {
    parts.push(t(data.context_count === 1 ? 'invContextCountOne' : 'invContextCount', { n: data.context_count }))
  }
  if (data.rag_chunks_used && data.rag_chunks_used > 0) {
    parts.push(t(data.rag_chunks_used === 1 ? 'invRagCountOne' : 'invRagCount', { n: data.rag_chunks_used }))
  }
  if (data.past_cases_used && data.past_cases_used > 0) {
    parts.push(t(data.past_cases_used === 1 ? 'invPastCountOne' : 'invPastCount', { n: data.past_cases_used }))
  }
  return parts.join(' · ')
}

export function TraceSection({
  trace,
  total,
  sources,
}: {
  trace: NonNullable<InvestigateResponse['tool_trace']>
  total?: number
  sources?: string
}) {
  const t = useT(dialogsCopy)
  /* agentic 的工具调用轨迹：Frame 卡头写「N 步，M 步失败」，
     面板里一条 Timeline，每步一个节点（成功 = 主色勾，失败 = 红叉），节点下面一个可折叠的
     小 Frame 装工具名 / 索引 / 命中数或错误；失败的默认展开。 */
  return (
    <Frame stacked spacing="sm" className="w-full">
      <FrameHeader>
        <div className="flex min-w-0 flex-col gap-0.5">
          <FrameTitle>{t('invSecAgentic')}</FrameTitle>
          <FrameDescription className="text-xs">
            {traceHeader(trace, total)}
            {sources && <> · {sources}</>}
          </FrameDescription>
        </div>
      </FrameHeader>
      <FramePanel>
        <Timeline defaultValue={trace.length}>
          {trace.map((step, i) => {
            const idx = parseTraceIndex(step.args)
            return (
              <TimelineItem key={i} step={i + 1}>
                <TimelineHeader>
                  <TimelineSeparator className="bg-border group-data-[orientation=vertical]/timeline:h-[calc(100%-1.25rem-0.5rem)] group-data-[orientation=vertical]/timeline:translate-y-6" />
                  <div className="flex min-w-0 flex-wrap items-center gap-2">
                    <TimelineTitle className="font-mono text-sm font-semibold">{step.tool}</TimelineTitle>
                    {idx && <span className="font-mono text-11 text-muted-foreground">{idx}</span>}
                    {step.error
                      ? step.refused
                        ? <Badge size="sm" variant="warning-light">{t('invStepRefused')}</Badge>
                        : <Badge size="sm" variant="destructive-light">{t('invStepFailed')}</Badge>
                      : <span className="text-xs tabular-nums text-muted-foreground">{t(step.hit_count === 1 && !step.truncated ? 'invStepHitsOne' : 'invStepHits', { n: step.truncated ? `≥${step.hit_count}` : step.hit_count })}</span>}
                    {typeof step.duration_ms === 'number' && (
                      <span className="font-mono text-11 tabular-nums text-muted-foreground">{step.duration_ms} ms</span>
                    )}
                  </div>
                  <TimelineIndicator
                    className={cn(
                      'flex size-5 items-center justify-center border-none bg-primary text-primary-foreground',
                      step.error && (step.refused
                        ? 'bg-warning/10 text-warning-foreground dark:bg-warning/20 dark:text-warning'
                        : 'bg-destructive/10 text-destructive dark:bg-destructive/20'),
                    )}
                  >
                    <HugeiconsIcon icon={step.error ? Cancel01Icon : CheckIcon} strokeWidth={2} className="size-3" aria-hidden="true" />
                  </TimelineIndicator>
                </TimelineHeader>
                <TimelineContent className="mt-2">
                  <Frame stacked dense spacing="sm">
                    <Collapsible defaultOpen={!!step.error} className="group/collapsible">
                      <CollapsibleTrigger type="button" className="flex w-full" aria-label={step.tool}>
                        <FrameHeader className="flex grow flex-row items-center justify-between gap-2">
                          <span className="min-w-0 truncate text-sm font-medium text-muted-foreground">{t('invStepArgs')}</span>
                          <HugeiconsIcon icon={ChevronRightIcon} strokeWidth={2} className="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-data-open/collapsible:rotate-90" aria-hidden="true" />
                        </FrameHeader>
                      </CollapsibleTrigger>
                      <CollapsibleContent>
                        <FramePanel className="space-y-2">
                          <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-11 leading-[1.5] text-fg-muted">{step.args}</pre>
                          {step.error && (
                            <div className={cn('font-mono text-11 leading-[1.5]', step.refused ? 'text-warning-foreground dark:text-warning' : 'text-destructive')}>{step.error}</div>
                          )}
                        </FramePanel>
                      </CollapsibleContent>
                    </Collapsible>
                  </Frame>
                </TimelineContent>
              </TimelineItem>
            )
          })}
        </Timeline>
      </FramePanel>
    </Frame>
  )
}

/** Best-effort pull of the `index` out of the tool-call args JSON for display. */
function parseTraceIndex(args: string): string | null {
  try {
    const o = JSON.parse(args) as { index?: unknown }
    return typeof o.index === 'string' ? o.index : null
  } catch {
    return null
  }
}

/** Marks a report item whose entities / time the retrieved evidence doesn't
 *  contain (backend copilot_evidence_check); the tooltip names what's missing. */
function UnverifiedBadge({ values }: { values: string[] | null }) {
  const t = useT(dialogsCopy)
  if (!values) return null
  const detail = t('invUnverifiedTitle', { v: values.join(', ') })
  return (
    <Badge size="sm" variant="warning-light" className="ml-1.5 align-middle" title={detail}>
      {t('invUnverified')}
      {/* the tooltip isn't reachable by keyboard / screen reader */}
      <span className="sr-only">{`: ${detail}`}</span>
    </Badge>
  )
}

function DegradedBanner({ body }: { body: string }) {
  const t = useT(dialogsCopy)
  return (
    <div
      role="status"
      className={cn(
        'flex items-start gap-3 rounded-xl bg-accent px-4 py-3',
        '[box-shadow:var(--shadow-ring-light)]',
      )}
    >
      <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="flex-1 text-13 leading-[1.5] text-fg-muted">
        <div className="mb-0.5 font-medium text-foreground">{t('degradedTitle')}</div>
        {body}
      </div>
    </div>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="space-y-2">
      <LabelMono>{title}</LabelMono>
      {children}
    </section>
  )
}

function LoadingBlock({ stages }: { stages: InvestigateStageEvent[] }) {
  const t = useT(dialogsCopy)
  // Before the first SSE stage lands, keep the original single-line spinner so an
  // empty box never flashes.
  if (stages.length === 0) {
    return (
      <div className="flex items-center gap-3 px-1 py-8 text-14 text-fg-muted">
        <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin text-info" />
        <span>{t('invAnalysing')}</span>
      </div>
    )
  }
  const done = stages.filter((s) => s.status === 'done').length
  /* 进度阶段：完成的是主色勾，进行中的是带光环的转圈。 */
  return (
    <div className="px-1 py-6" role="status" aria-live="polite">
      <Timeline value={done}>
        {stages.map((s, i) => (
          <TimelineItem key={s.key} step={i + 1} className="group-data-[orientation=vertical]/timeline:not-last:pb-4">
            <TimelineHeader>
              <TimelineSeparator className="bg-border group-data-[orientation=vertical]/timeline:h-[calc(100%-1.25rem-0.5rem)] group-data-[orientation=vertical]/timeline:translate-y-6" />
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <TimelineTitle className={cn('text-sm', s.status === 'done' ? 'text-foreground' : 'font-semibold text-fg-strong')}>
                  {s.label}{s.status === 'active' && '…'}
                </TimelineTitle>
                {s.detail && <span className="font-mono text-12 text-muted-foreground">{s.detail}</span>}
              </div>
              <TimelineIndicator
                className={cn(
                  'flex size-5 items-center justify-center border-none',
                  s.status === 'done' ? 'bg-primary text-primary-foreground' : 'bg-muted text-muted-foreground ring-2 ring-primary/20',
                )}
              >
                {s.status === 'done'
                  ? <HugeiconsIcon icon={CheckIcon} strokeWidth={2} className="size-3" aria-hidden="true" />
                  : <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-3 animate-spin text-info" aria-hidden="true" />}
              </TimelineIndicator>
            </TimelineHeader>
          </TimelineItem>
        ))}
      </Timeline>
    </div>
  )
}

function ErrorBlock({ message, onRetry }: { message: string; onRetry: () => void }) {
  const t = useT(dialogsCopy)
  return (
    <div className={cn('flex items-start gap-3 rounded-xl bg-destructive-subtle px-4 py-3', '[box-shadow:0_0_0_1px_rgba(255,91,79,0.3)]')}>
      <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="flex-1 text-13 leading-[1.5] text-destructive-foreground">
        <div>{message}</div>
        <button
          onClick={onRetry}
          className="mt-2 inline-flex items-center gap-1 rounded-md bg-card px-2 py-1 text-12 font-medium text-foreground [box-shadow:var(--shadow-ring-light)] hover:[box-shadow:var(--shadow-ring)]"
        >
          {t('retry')}
        </button>
      </div>
    </div>
  )
}

function sevTone(s: Severity) { return (`sev-${s}` as const) }
function confTone(c: Confidence) {
  if (c === 'high') return 'sev-info' as const
  if (c === 'medium') return 'gray' as const
  return 'sev-medium' as const
}
