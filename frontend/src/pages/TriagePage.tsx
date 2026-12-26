// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { AlertCircleIcon, Cancel01Icon, ChevronDownIcon, Download01Icon, HistoryIcon, LightbulbIcon, SaveIcon, ShieldAlertIcon, SparklesIcon, TriangleAlertIcon } from '@hugeicons/core-free-icons'
import { api, flattenAlert, type ApiError, type TriageCluster as Cluster, type TriageBatchResponse as TriageResult } from '@/lib/api'
import { getRouteApi } from '@tanstack/react-router'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Frame, FramePanel } from '@/components/reui/frame'
import { MixDonut, type DonutSlice } from '@/components/charts/mix-donut'
import { ClusterQueue } from '@/components/triage/ClusterQueue'
import { NoisePanel } from '@/components/triage/NoisePanel'
import { StatCards, type StatCard } from '@/components/shared/stat-cards'
import { PageHeader } from '@/components/shell/page-header'
import { Button } from '@/components/ui/button'
import { GatedButton } from '@/components/gated-button'
import { Label } from '@/components/ui/label'
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'
import { Input } from '@/components/ui/input'
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from '@/components/ui/input-group'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Textarea } from '@/components/ui/textarea'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { Skeleton } from '@/components/ui/skeleton'
import { IndexCombobox } from '@/components/IndexCombobox'
import { Pill } from '@/components/ui/Pill'
import { InvestigationDialog } from '@/components/InvestigationDialog'
import { downloadCsv, escapeCell } from '@/lib/csv'
import { takeHandoff } from '@/lib/handoff'
import { getStatusLocal, loadStatuses, probeSync, runScope, saveStatus, statusLabel, STATUS_ORDER, type TriageStatus } from '@/lib/triageStatus'
import { allowOrUpgrade } from '@/lib/entitlements'
import { useT, uiLocale } from '@/lib/i18n'
import { commonCopy } from '@/locales/common'
import { triageCopy } from '@/locales/triage'
import { classifyError } from '@/lib/errorHelp'
import { syncWarning } from '@/lib/syncHealth'
import { cn } from '@/lib/utils'
import { severityLabel } from '@/lib/severity'
import { byRank, intentLabel, rankLabel } from '@/lib/triageRank'
import {
  archiveToResult, archiveWindow, canWriteBack, esIdIndex, indexFromAlertIds, onSameRun, planWriteBack, savedRunHead, savedRunProvenance,
  sendWriteBack, type WriteBackProgress, summarizeEsStates, type EsClusterState, writeBackNote,
} from '@/pages/triageRun'
import { SplErrorBadge } from '@/components/spl-error-badge'

type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical'

/* ES notable 索引；本机没装 ES 时 copilot.conf [alerts] index 可改，这里只是兜底。 */
const DEFAULT_ALERT_INDEX = 'notable'

const routeApi = getRouteApi('/_app/triage')

/* Base UI 的 Select 不能拿空串当值（空串 = 没选），所以"全部"用哨兵。 */
const ALL = '__all__'

/* 环形图里严重度用自己的语义色刻度，不用图表调色板。 */
const SEV_FILL: Record<string, string> = {
  critical: 'var(--color-foreground)',
  high: 'var(--color-destructive)',
  medium: 'var(--color-warning)',
  low: 'var(--color-muted-foreground)',
  info: 'var(--color-info)',
  unrated: 'var(--color-fg-faint)',
}

/* 模型没给评级的簇单独成桶：severity 只是 info 占位，混进 info 会把「没评」读成「评了低」。 */
const SEV_BUCKETS = ['critical', 'high', 'medium', 'low', 'info', 'unrated'] as const
type SevBucket = (typeof SEV_BUCKETS)[number]

function sevBucket(c: Cluster): SevBucket {
  return c.rated === false ? 'unrated' : normalizeSev(c.severity)
}

/** Best-effort extraction of an alert doc's source index. */
function alertIndex(doc: Record<string, unknown>): string | null {
  const src = doc?._source as Record<string, unknown> | undefined
  const candidates = [doc?.index, doc?.source_index, doc?._index, src?.index, src?._index]
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim()) return c.trim()
  }
  return null
}

/* SPL 的 search 片段，不是整条查询：后端拼成 `search index=… earliest=… <这里> | head N`。 */
const SPL_FILTER_PLACEHOLDER = 'urgency=high OR urgency=critical'

export function TriagePage() {
  const t = useT(triageCopy)
  const bucketLabel = useCallback((b: string) => (b === 'unrated' ? t('notRated') : severityLabel(b)), [t])
  // 交接来的告警（实时告警／智能查询「送去分诊」）。空 = 走 ES 拉取。
  const [handoffAlerts, setHandoffAlerts] = useState<Record<string, unknown>[]>([])
  const [esIndex, setEsIndex] = useState(DEFAULT_ALERT_INDEX)
  const [esQuery, setEsQuery] = useState('')
  const [windowMinutes, setWindowMinutes] = useState(60)
  const [maxAlerts, setMaxAlerts] = useState(100)
  const [maxClustersToLlm, setMaxClustersToLlm] = useState(30)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const maxClustersRef = useRef<HTMLInputElement>(null)
  /* The truncation banner's "Raise the cap": open Advanced, then focus the field
     once the panel has rendered it. */
  const openCapField = useCallback(() => {
    setAdvancedOpen(true)
    requestAnimationFrame(() => {
      const el = maxClustersRef.current
      if (!el) return
      el.scrollIntoView({ block: 'center', behavior: 'smooth' })
      el.focus({ preventScroll: true })
      el.select()
    })
  }, [])
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [result, setResult] = useState<TriageResult | null>(null)
  const [handoffNote, setHandoffNote] = useState<string | null>(null)
  /* Chat result rows come with their turn's SPL (undefined = alerts, not result rows). */
  const [handoffSpl, setHandoffSpl] = useState<string | null | undefined>(undefined)
  /* The SPL of the rows behind the shown result (set per run): an investigation
     opened from one of its clusters carries it, like the chat page does. */
  const [runSpl, setRunSpl] = useState<string | null | undefined>(undefined)
  // Notice when a pasted batch is auto-truncated to the cap (Wave fix #3).
  const [truncateNote, setTruncateNote] = useState<string | null>(null)
  // The alerts actually triaged in paste mode — kept so "深入调查" can recover the
  // real source index of each cluster instead of hardcoding one (#4).
  const [pastedAlerts, setPastedAlerts] = useState<Record<string, unknown>[]>([])
  // cluster_id → source index, captured at save time and restored when a past
  // run is re-loaded. Without it, a loaded run has no pastedAlerts to resolve
  // against, so every 深入调查 fell back to the alerts-default index.
  const [savedIndexMap, setSavedIndexMap] = useState<Record<string, string> | null>(null)
  // Cluster → Investigation dialog (Round 12).
  const [investigateAlert, setInvestigateAlert] = useState<Record<string, unknown> | null>(null)
  const [investigateCluster, setInvestigateCluster] = useState<Cluster | null>(null)
  const [investigateIndex, setInvestigateIndex] = useState(DEFAULT_ALERT_INDEX)

  // Team-shared cluster disposition (Wave 2 #6) — loaded from the server.
  // Kept per run: cluster ids are c1…cN again in every run, so a mark keyed by
  // the bare id would land on an unrelated cluster of the next run (and be
  // written back to its notables). `runKey` names the run being shown.
  const [statuses, setStatuses] = useState<Record<string, TriageStatus>>({})
  const [runKey, setRunKey] = useState<string | null>(null)
  const scope = useMemo(() => (runKey ? runScope(runKey) : null), [runKey])
  const statusOf = (id: string): TriageStatus => statuses[id] ?? (scope ? getStatusLocal(id, scope) : 'open')
  /* A run opened again later (saved / archive / auto-triage) rather than just
     run: its notables may have moved on in ES since, so the page reads their
     current ES state (esStates) before anyone writes back. An archive run also
     names its record in the write-back audit row. */
  const [loadedFrom, setLoadedFrom] = useState<'saved' | 'archive' | 'auto' | null>(null)
  const [esStates, setEsStates] = useState<Record<string, EsClusterState> | null>(null)
  // Write-back waits for the run's dispositions: before they load every
  // cluster reads as open. The ref lets async work check it is still on this run.
  const [statusesLoaded, setStatusesLoaded] = useState(false)
  // A re-opened run also waits for its ES states, so the analyst sees them first.
  const [esStatesDone, setEsStatesDone] = useState(false)
  const runKeyRef = useRef<string | null>(null)
  // Side-by-side compare tray (Wave 3 #8) — selected cluster_ids.
  const [compareIds, setCompareIds] = useState<string[]>([])
  function showRun(r: TriageResult, key: string, from: 'saved' | 'archive' | 'auto' | null = null) {
    runKeyRef.current = key
    // Cluster ids restart at c1 in every run: a compare pick or a ticked row from
    // the previous run would point at an unrelated cluster of this one (and a bulk
    // write-back would send that cluster's notables). The queue is keyed by run.
    setCompareIds([])
    setStatuses({})
    setStatusesLoaded(false)
    setEsStates(null)
    setEsStatesDone(false)
    setLoadedFrom(from)
    setRunKey(key)
    setResult(r)
  }
  /* Save / export feedback. sonner keeps the same rule the hand-rolled note had: a success message
   * expires, an error stays until it is dismissed — someone who looked away
   * must not miss the one message that says the save did NOT happen. */
  const showNote = useCallback((text: string, tone: 'ok' | 'err') => {
    if (tone === 'ok') toast.success(text)
    else toast.error(text, { duration: Infinity })
  }, [])

  // P0: warn when disposition can't reach the server (local-only, team won't see it).
  const [syncWarn, setSyncWarn] = useState<string | null>(null)
  // P0-A：装了 ES 才露「写回 ES」。
  const [esInstalled, setEsInstalled] = useState(false)
  const [notableStub, setNotableStub] = useState(false)
  const writable = (c: Cluster) => canWriteBack(c, notableStub)
  const canWriteBackNow = esInstalled && statusesLoaded && (!loadedFrom || esStatesDone)
  useEffect(() => {
    void api.alertIngestStatus().then((st) => { setEsInstalled(st.es_installed); setNotableStub(st.notable_stub) }).catch(() => {})
  }, [])
  /* 整簇写回：每个簇按它当前的 Copilot 处置翻成 ES 状态；同状态的簇合并成一次
     调用（notable_update 一次最多 100 条，簇的 alert_ids 就是 notable 的 event_id）。 */
  async function writeBackEs(list: Cluster[]) {
    if (!allowOrUpgrade('es_incident_writeback')) return
    // Open clusters are never written (they would reset ES to New); only ES
    // notable ids go to real ES, any id to a test stub.
    const plan = planWriteBack(list, statusOf, { loaded: statusesLoaded && (!loadedFrom || esStatesDone), stub: notableStub })
    if (plan.waiting) {
      showNote(t('writeBackWaitStatuses'), 'err')
      return
    }
    const skipped = [
      ...(plan.open > 0 ? [t(plan.open === 1 ? 'writeBackEsSkippedOpenOne' : 'writeBackEsSkippedOpen', { n: plan.open })] : []),
      ...(plan.notEs > 0 ? [t(plan.notEs === 1 ? 'writeBackEsSkippedNotEsOne' : 'writeBackEsSkippedNotEs', { n: plan.notEs })] : []),
    ]
    if (plan.groups.length === 0) {
      showNote(skipped.join('; '), 'err')
      return
    }
    // The backend holds back any notable ES has ended (or has no state for)
    // that this would reopen: those come back as reopen_ids and are sent
    // again, only they, after a confirm (sendWriteBack).
    const startKey = runKeyRef.current
    const origin = loadedFrom === 'archive' && runKey ? { origin: 'archive' as const, analysis_id: runKey } : {}
    // ES 里已经是这个状态的 notable 后端不再写（skip_unchanged）——同一簇点两次不会多一条备注。
    const p: WriteBackProgress = { n: 0, same: 0, invalid: 0, declined: 0 }
    try {
      await sendWriteBack(
        plan.groups,
        (req) => api.notableUpdate({ ...req, skip_unchanged: true, ...origin }),
        (k) => window.confirm(t(k === 1 ? 'confirmReopenEsIdsOne' : 'confirmReopenEsIds', { n: k })),
        p,
      )
      showNote(writeBackNote(t, p, skipped), 'ok')
    } catch (e) {
      // 前面的批次可能已经写进去了 —— 失败也要把已写的条数说出来。
      const err = t('writeBackEsErr', { err: (e as ApiError).message })
      const sofar = writeBackNote(t, p, skipped, true)
      showNote(sofar ? `${sofar}; ${err}` : err, 'err')
    }
    // Refresh the ES column, unless the page has moved to another run meanwhile.
    if (esStates && result) {
      void readEsStates(result.clusters).then(onSameRun(() => runKeyRef.current, startKey, setEsStates))
    }
  }

  /** Current ES state per cluster of the shown run; null when ES can't be read. */
  async function readEsStates(clusters: Cluster[]): Promise<Record<string, EsClusterState> | null> {
    const ids = [...new Set(clusters.flatMap((c) => c.alert_ids.map(String)).filter((id) => esIdIndex(id) !== null))]
    if (ids.length === 0) return null
    try {
      const rows = await api.notableStates(ids)
      if (rows.length === 0) return null
      const byId = Object.fromEntries(rows.map((r) => [r.event_id, r]))
      const out: Record<string, EsClusterState> = {}
      for (const c of clusters) {
        const s = summarizeEsStates(c.alert_ids, byId)
        if (s) out[c.cluster_id] = s
      }
      return out
    } catch {
      return null // no ES state shown; write-back itself still works
    }
  }

  function toggleCompare(id: string) {
    setCompareIds((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]))
  }

  // Resolve the ES index to investigate a cluster against. In ES mode that's the
  // queried index; in paste mode we recover the real index carried by one of the
  // cluster's own source alerts (handoffs from the Query page carry business-log
  // indices), falling back to the security-alerts default only as a last resort.
  function indexForCluster(c: Cluster): string {
    // A restored past run carries its own resolved index per cluster.
    const fromSaved = savedIndexMap?.[c.cluster_id]
    if (fromSaved) return fromSaved
    // A re-opened run without an index map (archive, older saves): ES ids carry it.
    if (loadedFrom) {
      const fromIds = indexFromAlertIds(c.alert_ids)
      if (fromIds) return fromIds
    }
    if (handoffAlerts.length === 0) return esIndex.trim() || DEFAULT_ALERT_INDEX
    const ids = new Set(c.alert_ids.map(String))
    for (const a of pastedAlerts) {
      const id = a?._id
      if (id != null && ids.has(String(id))) {
        const idx = alertIndex(a)
        if (idx) return idx
      }
    }
    for (const a of pastedAlerts) {
      const idx = alertIndex(a)
      if (idx) return idx
    }
    return DEFAULT_ALERT_INDEX
  }

  function openInvestigate(c: Cluster) {
    setInvestigateIndex(indexForCluster(c))
    setInvestigateAlert(clusterToAlert(c))
    setInvestigateCluster(c)
  }

  /* The ONE place a cluster's disposition changes. Lifted out of the card's
   * inline handler so the investigation dialog can mark the same cluster
   * through it — the dialog used to write a separate `inv:` key that this page
   * never reads, so a cluster marked 已处置 in the dialog still showed 未处置
   * in the list behind it. */
  function changeClusterStatus(c: Cluster, next: TriageStatus, askEscalate = true) {
    changeClusterStatuses([c], next, askEscalate)
  }

  /* Bulk-safe: one confirm for the whole selection, not one per cluster.
   * `askEscalate=false` when the investigation dialog marks the cluster — it
   * asks (and pushes its own conclusion) itself, so asking here too meant two
   * prompts and up to two on-call pushes. */
  function changeClusterStatuses(cs: Cluster[], next: TriageStatus, askEscalate = true) {
    if (!scope || cs.length === 0) return
    const newlyEscalated = next === 'escalated' ? cs.filter((c) => statusOf(c.cluster_id) !== 'escalated') : []
    setStatuses((s) => ({ ...s, ...Object.fromEntries(cs.map((c) => [c.cluster_id, next])) }))
    void Promise.all(cs.map((c) => saveStatus(c.cluster_id, next, scope))).then((oks) => {
      setSyncWarn(oks.every(Boolean) ? null : syncWarning(t('syncScopeStatus')))
    })
    // 升级 → 询问是否推送值班（仅在从非升级切到升级时触发一次）
    if (!askEscalate || newlyEscalated.length === 0 || !window.confirm(t('confirmEscalate'))) return
    void Promise.all(newlyEscalated.map((c) => api.triageEscalate(c as unknown as Record<string, unknown>)))
      .then((rs) => {
        const n = rs.reduce((sum, r) => sum + r.dispatched, 0)
        if (n > 0) showNote(t(n === 1 ? 'okDispatchedOne' : 'okDispatched', { n }), 'ok')
        else setSyncWarn(t('warnNoChannel'))
      })
      .catch((e) =>
        setSyncWarn(t('errEscalate', { err: e instanceof Error ? e.message : '' })),
      )
  }

  // Pull the team's dispositions whenever a fresh result lands so marks made by
  // other analysts show up. Async setState → not the sync set-state-in-effect.
  useEffect(() => {
    if (!result || !scope) return
    let alive = true
    void loadStatuses(scope).then((s) => { if (alive) { setStatuses(s); setStatusesLoaded(true) } })
    void probeSync().then((ok) =>
      setSyncWarn(ok ? null : syncWarning(t('syncScopeStatus'))),
    )
    return () => { alive = false }
  }, [result, scope, t])

  // A re-opened run: show what ES has for its notables now.
  useEffect(() => {
    if (!result || !loadedFrom || !esInstalled) return
    let alive = true
    void readEsStates(result.clusters).then((s) => { if (alive) { setEsStates(s); setEsStatesDone(true) } })
    return () => { alive = false }
  }, [result, loadedFrom, esInstalled])

  // 默认拉取的索引跟着告警源配置（copilot.conf [alerts] index）走；写死 notable
  // 会让没装 ES、告警源另配的实例一进来就分诊一个空索引。用户已改过就不覆盖。
  useEffect(() => {
    api.alertIngestStatus()
      .then(({ index }) => {
        if (!index) return
        setEsIndex((cur) => (cur === DEFAULT_ALERT_INDEX ? index : cur))
        setInvestigateIndex((cur) => (cur === DEFAULT_ALERT_INDEX ? index : cur))
      })
      .catch(() => {}) // 拿不到配置就留兜底值，不打断分诊页
  }, [])

  // Pick up a handoff from the Query page ("送去分诊").
  useEffect(() => {
    const h = takeHandoff('triage')
    if (h && h.alerts.length > 0) {
      // eslint-disable-next-line react-hooks/set-state-in-effect -- hydrate once from the Query-page handoff
      setHandoffAlerts(h.alerts)
      setHandoffSpl(h.resultSpl)
      setHandoffNote(h.sourceNote ?? t(h.alerts.length === 1 ? 'handoffReceivedOne' : 'handoffReceived', { n: h.alerts.length }))
    }
  }, [t])

  /* 告警页「去批量分诊」带 `?run=<id>`：把那次自动分诊的结果直接摆出来，不再
     重跑模型（结果已经在 KV 里）。 */
  const { run: runParam, archive: archiveParam } = routeApi.useSearch()
  useEffect(() => {
    if (!runParam) return
    let alive = true
    api.autoTriageRun(runParam).then((r) => {
      if (!alive || !r) return
      showRun(r.result, `auto-${runParam}`, 'auto')
      setRunSpl(undefined)
      setHandoffNote(t('runLoaded', { rule: r.search_name, ts: (r.ts_iso ?? '').slice(0, 19).replace('T', ' ') }))
    }).catch(() => {})
    return () => { alive = false }
  }, [runParam, t])

  /* 分析记录「在批量分诊中打开」带 `?archive=<记录 id>`：归档的分诊记录照「已保存的
     分诊」载入。新跑的分诊 run_id 就是它的归档 id，所以当时标的处置也跟着回来。 */
  useEffect(() => {
    if (!archiveParam) return
    let alive = true
    api.analysisDetail(archiveParam).then((rec) => {
      if (!alive || rec.kind !== 'triage') return
      showRun(archiveToResult(rec.payload, rec.id), rec.id, 'archive')
      const w = archiveWindow(rec.payload)
      if (w) setWindowMinutes(w)
      setSavedIndexMap(null)
      setRunSpl(undefined)
      const ts = new Date(rec.created_at * 1000)
      showNote(t('archiveLoaded', { ts: Number.isNaN(ts.getTime()) ? '' : ts.toLocaleString(uiLocale()) }), 'ok')
    }).catch((e) => { if (alive) setErrorMsg((e as ApiError).message || t('errRequest')) })
    return () => { alive = false }
  }, [archiveParam, showNote, t])

  async function onSubmit() {
    setErrorMsg(null)
    setResult(null)
    setRunKey(null)
    runKeyRef.current = null
    setStatuses({})
    setStatusesLoaded(false)
    setRunSpl(handoffAlerts.length > 0 ? handoffSpl : undefined)
    setTruncateNote(null)
    setSavedIndexMap(null) // a fresh run resolves indices live, not from a saved map
    let payload: Parameters<typeof api.triageBatch>[0]
    if (handoffAlerts.length > 0) {
      let alerts = handoffAlerts
      // Backend caps the batch at MAX_ALERTS; truncate up front (with a clear
      // notice) instead of sending an oversized body that hard-400s.
      if (alerts.length > maxAlerts) {
        setTruncateNote(t('truncateNote', { got: alerts.length, max: maxAlerts }))
        alerts = alerts.slice(0, maxAlerts)
      }
      setPastedAlerts(alerts.map(flattenAlert))
      payload = {
        alerts,
        max_alerts: maxAlerts,
        max_clusters_to_llm: maxClustersToLlm,
        resultSpl: handoffSpl,
      }
    } else {
      if (!esIndex.trim()) return setErrorMsg(t('errIndexRequired'))
      const rawQ = esQuery.trim()
      // 只读闸门在后端（toolguard），这里只拦最明显的：过滤片段不能自带管道。
      if (rawQ.includes('|')) return setErrorMsg(t('errQueryJson', { err: rawQ.slice(0, 40) }))
      payload = {
        index: esIndex.trim(),
        query: rawQ || undefined,
        window_minutes: windowMinutes,
        max_alerts: maxAlerts,
        max_clusters_to_llm: maxClustersToLlm,
      }
    }
    setLoading(true)
    try {
      const r = await api.triageBatch(payload)
      showRun(r, r.run_id || `local-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`)
    } catch (e) {
      setErrorMsg((e as ApiError).message || t('errRequest'))
    } finally {
      setLoading(false)
    }
  }

  const sortedClusters = useMemo(
    () => (result ? [...result.clusters].sort(byRank) : []),
    [result],
  )

  /* 结果列表的分流。一次分诊常有几十组，而"先看哪几组"就是这一页存在的理由——
     严重度和处置状态各一个筛选，比让人从头滚到尾快。导出 CSV 走的仍是全量，
     筛选是看的方式，不是结果本身。 */
  const [sevFilter, setSevFilter] = useState<string>(ALL)
  const [statusFilter, setStatusFilter] = useState<string>(ALL)

  const visibleClusters = useMemo(
    () =>
      sortedClusters.filter((c) => {
        if (sevFilter !== ALL && sevBucket(c) !== sevFilter) return false
        if (statusFilter !== ALL) {
          const st = statuses[c.cluster_id] ?? (scope ? getStatusLocal(c.cluster_id, scope) : 'open')
          if (st !== statusFilter) return false
        }
        return true
      }),
    [scope, sevFilter, sortedClusters, statusFilter, statuses],
  )

  const sevSlices = useMemo<DonutSlice[]>(
    () =>
      SEV_BUCKETS
        .map((sv) => ({
          key: sv,
          name: bucketLabel(sv),
          count: sortedClusters.filter((c) => sevBucket(c) === sv).length,
          color: SEV_FILL[sv],
        }))
        .filter((s) => s.count > 0),
    [bucketLabel, sortedClusters],
  )

  const sevCounts = useMemo(() => {
    const out: Record<string, number> = {}
    for (const c of sortedClusters) {
      const s = sevBucket(c)
      out[s] = (out[s] ?? 0) + 1
    }
    return out
  }, [sortedClusters])
  const truncatedCount = result
    ? result.skipped_clusters?.filter((s) => s.reason === 'over_max_clusters').length
      ?? Math.max(0, result.total_clusters - result.scored_clusters)
    : 0

  async function onSaveRun() {
    if (!result) return
    // Saved under the run's own key, so reopening it finds the marks made on it.
    // Saving the same run again updates that entry: an empty note keeps the
    // old one, and a pre-2.0.18 save keeps its bare-key noise statistics.
    const runId = runKey ?? `${Date.now()}`
    const prev = (await api.stateGet<SavedRun>('triage_result', runId).catch(() => null))?.value ?? null
    const note = window.prompt(t('promptSaveNote'), prev?.note ?? '')
    if (note === null) return // Cancel means don't save, not "save with no note"
    // Snapshot each cluster's resolved source index so a re-loaded run can still
    // investigate against the right index (the raw alerts aren't persisted).
    const indexMap: Record<string, string> = {}
    for (const c of result.clusters) indexMap[c.cluster_id] = indexForCluster(c)
    try {
      await api.statePut('triage_result', runId, {
        ...savedRunHead(prev, runId, note, new Date().toISOString()),
        result,
        index_map: indexMap,
        ...savedRunProvenance(runSpl),
      })
      showNote(t('okSaved'), 'ok')
    } catch (e) {
      showNote(e instanceof Error ? `${t('errSave')}: ${e.message}` : t('errSave'), 'err')
    }
  }

  function loadSavedRun(run: SavedRun) {
    // Runs saved before 2.0.18 have no run_key: their marks were bare
    // cluster ids, which are not carried over.
    showRun(run.result, run.run_key ?? run.id, 'saved')
    setSavedIndexMap(run.index_map ?? null)
    setRunSpl(run.result_spl)
  }

  function onExportCsv() {
    if (!result) return
    const ts = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)
    downloadCsv(`triage-${ts}.csv`, clustersToCsv(sortedClusters, statuses))
  }

  return (
    <div className="@container flex w-full flex-col gap-5">
      <PageHeader
        title={t('title')}
      />

      {/* The section's aria-label names the form; a visible "Submit alerts" title
          only repeated it (and the Start triage button below). */}
      <section aria-label={t('secSubmit')}>
      <Frame dense spacing="sm" className="flex w-full min-w-0 flex-col [--frame-panel-header-py-adjust:2px]">
        <FramePanel className="flex flex-col gap-4 bg-card shadow-none!">
          {/* 只剩「从 ES 拉」这一条输入。原来还有个「直接粘贴 JSON」的大文本框，
              那是联调期留下的：日常没人手抄告警 JSON，真正会走这条路的是从实时
              告警／智能查询「送去分诊」的交接 —— 交接照旧走同一条内部通道，下面
              那张卡片就是它，只是不再需要一个空文本框摆在页面正中。 */}
          {handoffAlerts.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2 rounded-md bg-info-subtle px-3 py-2 text-12 text-badge-fg">
              <HugeiconsIcon icon={ShieldAlertIcon} strokeWidth={2} className="size-3.5 shrink-0" />
              <span>{handoffNote ?? t(handoffAlerts.length === 1 ? 'handoffReceivedOne' : 'handoffReceived', { n: handoffAlerts.length })}</span>
              <Button
                variant="ghost"
                size="sm"
                className="ms-auto h-6 px-2 text-12"
                onClick={() => { setHandoffAlerts([]); setHandoffNote(null); setHandoffSpl(undefined) }}
              >
                {t('switchToEs')}
              </Button>
            </div>
          ) : (
            <div className="space-y-4">
              <Field label={t('fieldIndex')}>
                <IndexCombobox value={esIndex} onChange={setEsIndex} placeholder={DEFAULT_ALERT_INDEX} aria-label={t('fieldIndex')} />
              </Field>
              <Field label={t('fieldQuery')}>
                <Textarea
                  value={esQuery}
                  onChange={(e) => setEsQuery(e.target.value)}
                  placeholder={SPL_FILTER_PLACEHOLDER}
                  spellCheck={false}
                  className="min-h-[72px] font-mono text-12 leading-[1.55]"
                />
              </Field>
            </div>
          )}

          {/* WINDOW applies in both modes: in ES mode it bounds the pull; in
              paste mode it is the time window 深入调查 uses to gather context.
              It was hidden in paste mode, silently pinned at 60 min. */}
          {/* Kept first among the number inputs: walk_triage.mjs fills the first one. */}
          <Field label={t('fieldWindow')}>
            <InputGroup className="max-w-[160px]">
              <InputGroupInput
                type="number"
                min={1}
                value={windowMinutes}
                onChange={(e) => setWindowMinutes(clampInt(e.target.value, 1, 7 * 24 * 60, 60))}
                className="tabular-nums"
              />
              <InputGroupAddon align="inline-end">
                <InputGroupText>{t('unitMin')}</InputGroupText>
              </InputGroupAddon>
            </InputGroup>
          </Field>

          {/* Batch caps: the defaults fit almost every run, so they wait behind
              "Advanced". The truncation banner opens this and focuses the cap. */}
          <Collapsible open={advancedOpen} onOpenChange={setAdvancedOpen}>
            <CollapsibleTrigger className="inline-flex items-center gap-1 text-13 text-muted-foreground hover:text-foreground">
              {t('advanced')}
              <HugeiconsIcon icon={ChevronDownIcon} strokeWidth={2} className={cn('size-3.5 transition-transform', advancedOpen && 'rotate-180')} aria-hidden="true" />
            </CollapsibleTrigger>
            <CollapsibleContent className="grid grid-cols-2 gap-4 pt-3">
              <Field label={t('fieldMaxAlerts')}>
                <Input
                  type="number"
                  min={1}
                  max={100}
                  value={maxAlerts}
                  onChange={(e) => setMaxAlerts(clampInt(e.target.value, 1, 100, 100))}
                  className="tabular-nums"
                />
              </Field>
              <Field label={t('fieldMaxClusters')}>
                <Input
                  ref={maxClustersRef}
                  type="number"
                  min={1}
                  max={30}
                  value={maxClustersToLlm}
                  onChange={(e) => setMaxClustersToLlm(clampInt(e.target.value, 1, 30, 30))}
                  className="tabular-nums"
                />
              </Field>
            </CollapsibleContent>
          </Collapsible>

          <div className="flex items-center gap-3 pt-2">
            <GatedButton gate="write" variant="default" className="rounded-full" onClick={onSubmit} disabled={loading}>
              <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} className="size-3.5" />
              {loading ? t('running') : t('start')}
            </GatedButton>
            {/* Saved runs used to be reachable only after running a triage. */}
            {!result && !loading && <PastRuns onLoad={loadSavedRun} />}
          </div>
        </FramePanel>
      </Frame>
      </section>

      {errorMsg && <ErrorBanner message={errorMsg} />}
      {truncateNote && (
        <Banner icon={<HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} className="mt-0.5 size-4 shrink-0 text-destructive" />}>
          {truncateNote}
        </Banner>
      )}
      {loading && <LoadingSkeleton />}

      {result && !loading && (
        <section aria-label={t('secResult')} className="flex w-full min-w-0 flex-col gap-5">
          {!!result.rag_chunks_used && result.rag_chunks_used > 0 && (
            <div className="font-mono text-11 text-info">
              {t(result.rag_chunks_used === 1 ? 'ragUsedOne' : 'ragUsed', { n: result.rag_chunks_used })}
            </div>
          )}
          {result.degraded && (
            <Banner icon={<HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="mt-0.5 size-4 shrink-0 text-destructive" />}>
              {result.degraded_reason || t('degradedFallback')}
            </Banner>
          )}
          {result.truncated && (
            <Banner icon={<HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} className="mt-0.5 size-4 shrink-0 text-destructive" />}>
              {t(truncatedCount === 1 ? 'truncatedClustersOne' : 'truncatedClusters', {
                n: truncatedCount,
                max: maxClustersToLlm,
              })}{' '}
              <Button variant="link" size="sm" className="h-auto p-0 align-baseline" onClick={openCapField}>
                {t('raiseCap')}
              </Button>
            </Banner>
          )}
          <div className="grid min-w-0 auto-rows-fr items-stretch gap-5 @4xl:grid-cols-3">
            <div className="min-w-0 @4xl:col-span-2">
              <SummaryStrip result={result} />
            </div>
            <MixDonut
              className="h-full"
              title={t('sevMix')}
              centerLabel={t('centerClusters')}
              slices={sevSlices}
              emptyText={t('sevMixEmpty')}
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" className="rounded-full" size="sm" onClick={onSaveRun}>
              <HugeiconsIcon icon={SaveIcon} strokeWidth={2} className="size-3.5" />
              {t('saveRun')}
            </Button>
            <Button variant="outline" className="rounded-full" size="sm" onClick={onExportCsv}>
              <HugeiconsIcon icon={Download01Icon} strokeWidth={2} className="size-3.5" />
              {t('exportCsv')}
            </Button>
            <PastRuns onLoad={loadSavedRun} />
          </div>
          {syncWarn && (
            <Banner icon={<HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} className="mt-0.5 size-4 shrink-0 text-destructive" />}>
              {syncWarn}
            </Banner>
          )}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="text-sm text-muted-foreground">
              {visibleClusters.length === sortedClusters.length
                ? t(sortedClusters.length === 1 ? 'countAllOne' : 'countAll', { n: sortedClusters.length })
                : t('countFiltered', {
                    shown: visibleClusters.length,
                    total: sortedClusters.length,
                  })}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select value={sevFilter} onValueChange={(v) => setSevFilter(String(v))}>
                <SelectTrigger className="h-8! w-36" aria-label={t('filterBySeverity')}>
                  <SelectValue>
                    {(v) =>
                      String(v) === ALL
                        ? t('sevAll', { n: sortedClusters.length })
                        : t('sevOption', {
                            name: bucketLabel(String(v)),
                            n: sevCounts[String(v)] ?? 0,
                          })
                    }
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>{t('sevAll', { n: sortedClusters.length })}</SelectItem>
                  {SEV_BUCKETS
                    .filter((sv) => (sevCounts[sv] ?? 0) > 0)
                    .map((sv) => (
                      <SelectItem key={sv} value={sv}>
                        {t('sevOption', { name: bucketLabel(sv), n: sevCounts[sv] ?? 0 })}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>

              <Select value={statusFilter} onValueChange={(v) => setStatusFilter(String(v))}>
                <SelectTrigger className="h-8! w-36" aria-label={t('filterByStatus')}>
                  <SelectValue>
                    {(v) =>
                      String(v) === ALL ? t('statusAll') : statusLabel(String(v) as TriageStatus)
                    }
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>{t('statusAll')}</SelectItem>
                  {STATUS_ORDER.map((st) => (
                    <SelectItem key={st} value={st}>{statusLabel(st)}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>

          <ClusterQueue
            key={runKey ?? 'none'}
            clusters={visibleClusters}
            statuses={Object.fromEntries(sortedClusters.map((c) => [c.cluster_id, statusOf(c.cluster_id)]))}
            compareIds={compareIds}
            onChangeStatus={(c, next) => changeClusterStatus(c as Cluster, next)}
            onBulkChangeStatus={(cs, next) => changeClusterStatuses(cs as Cluster[], next)}
            onToggleCompare={toggleCompare}
            onInvestigate={(c) => openInvestigate(c as Cluster)}
            emptyText={t('noMatchingClusters')}
            onWriteBackEs={canWriteBackNow ? (cs) => void writeBackEs(cs as Cluster[]) : undefined}
            canWriteBack={writable}
            esStates={esStates ?? undefined}
          />
        </section>
      )}

      {/* P1 noise reduction: a follow-up to triage, so it sits under the result
          rather than ahead of the form. Collapsed; it scans only when opened. */}
      <NoisePanel />

      {compareIds.length >= 1 && (
        <CompareTray
          clusters={sortedClusters.filter((c) => compareIds.includes(c.cluster_id))}
          statuses={statuses}
          onRemove={(id) => toggleCompare(id)}
          onClear={() => setCompareIds([])}
          onInvestigate={(c) => openInvestigate(c)}
        />
      )}

      <InvestigationDialog
        open={!!investigateAlert}
        onOpenChange={(v) => { if (!v) { setInvestigateAlert(null); setInvestigateCluster(null) } }}
        alert={investigateAlert}
        resultSpl={runSpl}
        index={investigateIndex}
        windowMinutes={windowMinutes}
        dispo={
          investigateCluster
            ? statusOf(investigateCluster.cluster_id)
            : null
        }
        onDispoChange={(s) => { if (investigateCluster) changeClusterStatus(investigateCluster, s, false) }}
      />
    </div>
  )
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  // Real <label> so the eyebrow is programmatically tied to the control it wraps
  // (screen readers announce the input's name). Implicit association covers the
  // single-input Field uses here.
  return (
    <label className="block space-y-2">
      {/* 这些标签原来是 INDEX / MAX CLUSTERS TO LLM 这种全大写英文，全站只有这一页
          这么写；换成中文后等宽字体也一起去掉。 */}
      <Label className="text-xs text-muted-foreground">{label}</Label>
      {children}
    </label>
  )
}




/*
 * 结果概览，用 `StatCards`（和平台体检同一个区块）。
 *
 * 原来是四格，第四格是 TRUNCATED YES/NO —— 截断本来就有自己的 banner 在上面
 * 说清楚「哪几个聚类没打分、怎么办」，一个 YES 重复不了那句话。截断这件事现在
 * 由「已评分」那格的图标底色说：黄的就是没打完。
 */
function SummaryStrip({ result }: { result: TriageResult }) {
  const t = useT(triageCopy)
  const urgent = result.clusters.filter((c) => {
    const s = normalizeSev(c.severity)
    return s === 'high' || s === 'critical'
  }).length

  const cards: StatCard[] = [
    {
      label: t(result.total_clusters === 1 ? 'kpiTotalLabelOne' : 'kpiTotalLabel', { n: result.total_clusters }),
      title: t('kpiTotal'),
      value: result.total_alerts.toLocaleString(uiLocale()),
      icon: <HugeiconsIcon icon={ShieldAlertIcon} strokeWidth={2} aria-hidden="true" />,
    },
    {
      title: t('kpiScored'),
      value: result.scored_clusters.toLocaleString(uiLocale()),
      // 截断过就是黄的：这个数字比总组数小是有原因的，颜色得说出来。
      tone: result.truncated ? 'warning' : undefined,
      icon: <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} aria-hidden="true" />,
    },
    {
      title: t('kpiUrgent'),
      value: String(urgent),
      tone: urgent > 0 ? 'destructive' : undefined,
      icon: <HugeiconsIcon icon={TriangleAlertIcon} strokeWidth={2} aria-hidden="true" />,
    },
  ]
  return <StatCards cards={cards} />
}

function Banner({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return (
    <Alert variant="warning">
      {icon}
      <AlertDescription>{children}</AlertDescription>
    </Alert>
  )
}

function ErrorBanner({ message }: { message: string }) {
  const help = classifyError(message)
  return (
    <Alert variant="destructive">
      <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
      <AlertDescription>
        <div className="flex flex-col gap-1">
          <div className="break-words">{message}</div>
          {help.hint && (
            <div className="flex items-start gap-1 text-muted-foreground">
              <HugeiconsIcon icon={LightbulbIcon} strokeWidth={2} className="mt-0.5 size-3.5 shrink-0" />
              <span>{help.hint}</span>
            </div>
          )}
        </div>
      </AlertDescription>
    </Alert>
  )
}

const SEV_TONE: Record<Severity, 'sev-info' | 'sev-low' | 'sev-medium' | 'sev-high' | 'sev-critical'> = {
  info: 'sev-info',
  low: 'sev-low',
  medium: 'sev-medium',
  high: 'sev-high',
  critical: 'sev-critical',
}


function LoadingSkeleton() {
  const t = useT(triageCopy)
  const [secs, setSecs] = useState(0)
  const rootRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    // 表单比首屏高,这块进度在视口外 —— 冷启动验收时看起来像点了没反应。
    rootRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    const t = setInterval(() => setSecs((s) => s + 1), 1000)
    return () => clearInterval(t)
  }, [])
  const slow = secs >= 30
  return (
    <div ref={rootRef} className="reveal flex w-full min-w-0 flex-col gap-3">
      <div role="status" className="flex items-center gap-2 px-1">
        <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} className="size-3.5 animate-pulse text-info" />
        <span
          className={cn(
            'font-mono text-12 tabular-nums',
            slow ? 'text-destructive' : 'text-muted-foreground',
          )}
        >
          {t('loadingLine', { secs })}
          {slow ? t('loadingSlowHint') : ''}
        </span>
      </div>
      {[0, 1, 2].map((i) => (
        <Frame key={i} dense spacing="sm">
          <FramePanel className="flex flex-col gap-3 bg-card shadow-none!">
            <Skeleton className="h-4 w-2/5 rounded bg-secondary" />
            <Skeleton className="h-3 w-3/4 rounded bg-secondary" />
            <Skeleton className="h-3 w-1/2 rounded bg-secondary" />
          </FramePanel>
        </Frame>
      ))}
    </div>
  )
}

/** Synthesise an alert doc from a cluster summary so an investigation can
 * gather ES context around the subject. Shared by the card + compare tray. */
function clusterToAlert(c: Cluster): Record<string, unknown> {
  // Splunk 字段是平的（src_ip / user / host），主体字段名直接当键；样本里第一条
  // 就是真告警，有就整条带上，调查上下文更足。
  const sample = c.samples?.[0] ?? {}
  return {
    ...sample,
    ...(c.subject_field ? { [c.subject_field]: c.subject_value } : {}),
    rule_name: c.rule_id,
    signature: c.rule_id,
    attack_intent: c.attack_intent,
  }
}

function CompareTray({
  clusters,
  statuses,
  onRemove,
  onClear,
  onInvestigate,
}: {
  clusters: Cluster[]
  statuses: Record<string, TriageStatus>
  onRemove: (id: string) => void
  onClear: () => void
  onInvestigate: (c: Cluster) => void
}) {
  const t = useT(triageCopy)
  return (
    <section aria-label={t('secCompare')} className="w-full min-w-0">
      <div className="mb-2 flex items-center justify-between">
        <span className="font-mono text-xs text-muted-foreground">
          {t('compareHeading', { n: clusters.length })}
        </span>
        <Button variant="ghost" size="sm" onClick={onClear}>{t('clearCompare')}</Button>
      </div>
      {/* 四边都留 4px：卡片的边框是 box-shadow 画的 1px 环，落在盒子外面，
          容器只给 pb-2 的话上边和首尾两张卡的侧边会被 overflow 裁掉 ——
          和告警流那处是同一个毛病。 */}
      <div className="flex gap-3 overflow-x-auto p-1 pb-2">
        {clusters.map((c) => {
          const sev = normalizeSev(c.severity)
          const status = statuses[c.cluster_id] ?? 'open'
          return (
            <div
              key={c.cluster_id}
              className="flex w-[280px] shrink-0 flex-col gap-2 rounded-xl bg-card p-3 [box-shadow:var(--shadow-ring-light)]"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="text-16 font-semibold tabular-nums tracking-[-0.5px] text-foreground">
                    {rankLabel(c)}
                  </span>
                  {c.rated === false
                    ? <Pill tone="gray">{t('notRated')}</Pill>
                    : <Pill tone={SEV_TONE[sev]}>{severityLabel(sev)}</Pill>}
                </div>
                <button
                  onClick={() => onRemove(c.cluster_id)}
                  type="button"
                  title={t('removeFromCompare')}
                  aria-label={t('removeFromCompare')}
                  className="inline-flex size-6 items-center justify-center rounded-md text-fg-faint transition-colors hover:text-destructive"
                >
                  <HugeiconsIcon icon={Cancel01Icon} strokeWidth={2} className="size-3.5" />
                </button>
              </div>
              <div className="text-13 font-medium text-foreground">{intentLabel(c)}</div>
              <code
                className="block truncate font-mono text-11 text-muted-foreground"
                title={`${c.subject_field}=${c.subject_value}`}
              >
                {c.subject_field}=<span className="text-code-blue">{c.subject_value}</span>
              </code>
              <div className="flex items-center gap-2 font-mono text-11 text-muted-foreground">
                <span className="tabular-nums">
                  {t(c.count === 1 ? 'clusterAlertsOne' : 'clusterAlerts', { n: c.count })}
                </span>
                <span>·</span>
                <span>{statusLabel(status)}</span>
              </div>
              <p className="line-clamp-4 text-12 leading-[1.5] text-fg-strong">
                {c.recommendation}
              </p>
              {/* outside the clamped text, or a long recommendation hides it */}
              <SplErrorBadge items={c.spl_check} className="ml-0 self-start" />
              <button
                onClick={() => onInvestigate(c)}
                className="mt-auto inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-12 font-medium text-muted-foreground [box-shadow:var(--shadow-ring-light)] transition-colors hover:text-info"
              >
                <HugeiconsIcon icon={SparklesIcon} strokeWidth={2} className="size-3.5" />
                {t('investigate')}
              </button>
            </div>
          )
        })}
      </div>
    </section>
  )
}

function clustersToCsv(clusters: Cluster[], statuses: Record<string, TriageStatus>): string {
  // Reuse the shared, formula-injection-hardened cell escaper — the subject /
  // attack_intent / recommendation columns carry model- and data-derived text
  // (e.g. an attacker-controlled username) that must not execute in Excel/WPS.
  const esc = escapeCell
  const cols = [
    'priority_rank', 'severity', 'attack_intent', 'subject', 'count',
    'first_seen', 'last_seen', 'status', 'is_likely_fp', 'recommendation',
  ]
  const lines = [cols.join(',')]
  for (const c of clusters) {
    lines.push([
      // unrated: blank rank / intent, severity not_rated (not the info placeholder)
      c.rated === false ? '' : c.priority_rank, c.rated === false ? 'not_rated' : c.severity,
      c.rated === false ? '' : c.attack_intent,
      `${c.subject_field}=${c.subject_value}`, c.count,
      c.first_seen ?? '', c.last_seen ?? '',
      statuses[c.cluster_id] ?? 'open', c.is_likely_fp, c.recommendation,
    ].map(esc).join(','))
  }
  return '﻿' + lines.join('\n') + '\n'
}

interface SavedRun {
  id: string
  /** Disposition scope of the run (2.0.18+); older saves have none. */
  run_key?: string
  /** A pre-2.0.18 save re-saved: noise statistics still read its bare cluster-id marks. */
  legacy_keys?: boolean
  created_at: string
  note: string
  result: TriageResult
  /** cluster_id → source index, captured at save time (added later; may be absent
   *  on older saved runs, which then fall back to the alerts-default index). */
  index_map?: Record<string, string>
  /** The chat result's SPL when the run triaged chat rows (savedRunProvenance). */
  result_spl?: string | null
}

function PastRuns({ onLoad }: { onLoad: (r: SavedRun) => void }) {
  const t = useT(triageCopy)
  const c = useT(commonCopy)
  const [open, setOpen] = useState(false)
  const [runs, setRuns] = useState<Array<{ key: string; value: SavedRun }> | null>(null)
  // A failed fetch must NOT render as "还没有保存的分诊" — that reads as "your
  // saved triage runs are gone" and offers no retry.
  const [error, setError] = useState<string | null>(null)

  async function load() {
    setError(null)
    try {
      const { items } = await api.stateList<SavedRun>('triage_result')
      setRuns(items.filter((it) => it.value && it.value.result))
    } catch (e) {
      setError(e instanceof Error ? e.message : t('errLoadRuns'))
    }
  }

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        // Refetch on every open: a run saved since the last open must show up.
        if (next) void load()
      }}
    >
      <PopoverTrigger render={<Button variant="outline" className="rounded-full" size="sm" />}>
        <HugeiconsIcon icon={HistoryIcon} strokeWidth={2} className="size-3.5" />
        {t('pastRuns')}
      </PopoverTrigger>
      <PopoverContent
        align="start"
        sideOffset={6}
        className={cn(
          'max-h-[360px] w-[320px] gap-0 overflow-auto p-1.5 ring-0',
          'rounded-lg bg-card [box-shadow:var(--shadow-pop)]',
        )}
      >
        {error ? (
          <div className="px-3 py-4 text-center text-12 text-destructive">
            <div className="mb-2">{t('loadFailed', { err: error })}</div>
            <button type="button" onClick={() => void load()} className="underline underline-offset-2 hover:opacity-80">
              {c('retry')}
            </button>
          </div>
        ) : runs === null ? (
          <div className="px-3 py-4 text-center text-12 text-muted-foreground">{c('loading')}…</div>
        ) : runs.length === 0 ? (
          <div className="px-3 py-4 text-center text-12 text-fg-faint">{t('noSavedRuns')}</div>
        ) : (
          runs.map((r) => (
            <button
              key={r.key}
              type="button"
              onClick={() => {
                onLoad(r.value)
                setOpen(false)
              }}
              className="block w-full rounded-md px-2.5 py-2 text-left transition-colors hover:bg-accent"
            >
              <div className="truncate text-13 text-foreground">{r.value.note || t('noNote')}</div>
              <div className="font-mono text-11 text-muted-foreground">
                {(r.value.created_at || '').slice(0, 19).replace('T', ' ')} ·{' '}
                {r.value.result?.total_clusters == null
                  ? '?'
                  : t(r.value.result.total_clusters === 1 ? 'runClustersOne' : 'runClusters', { n: r.value.result.total_clusters })}
              </div>
            </button>
          ))
        )}
      </PopoverContent>
    </Popover>
  )
}

function clampInt(raw: string, min: number, max: number, fallback: number): number {
  const n = Number.parseInt(raw, 10)
  if (Number.isNaN(n)) return fallback
  if (n < min) return min
  if (n > max) return max
  return n
}

function normalizeSev(s: string): Severity {
  const v = (s || '').toLowerCase()
  if (v === 'critical' || v === 'high' || v === 'medium' || v === 'low' || v === 'info') return v
  return 'info'
}

