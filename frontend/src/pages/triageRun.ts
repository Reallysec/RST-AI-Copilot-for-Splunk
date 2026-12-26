// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { dispoToNotable, type NotableState, type NotableStatus, type TriageBatchResponse, type TriageCluster } from '@/lib/api'
import type { TriageStatus } from '@/lib/triageStatus'
import type { Translate } from '@/lib/i18n'
import { esDispositionLabel, esStatusLabel } from '@/locales/dialogs'
import type { TriageKey } from '@/locales/triage'

/**
 * The SPL provenance a saved triage run keeps, so investigating a cluster of a
 * re-loaded chat-origin run still masks its rows by that SPL.
 * undefined = ordinary alerts (no `from_result`); null = chat rows whose SPL is
 * unknown (masked fail-closed); a string = the result's SPL.
 */
export function savedRunProvenance(runSpl: string | null | undefined): { result_spl?: string | null } {
  return runSpl === undefined ? {} : { result_spl: runSpl }
}

/* ── A run re-opened later (saved, or out of the analysis archive) ─────────── */

/** ES notable ids are `<guid>@@<index>@@<time…|md5>`; anything else (`_cd@time`,
 *  a pasted row's id) is not something ES notable_update accepts. */
const ES_ID = /^[^@`\s]+@@([^@`\s]+)@@[^@`\s]+$/

export function esIdIndex(id: string): string | null {
  return ES_ID.exec(String(id))?.[1] ?? null
}

/** The cluster can be written back to ES: its alerts are ES notables. */
export function isEsCluster(c: { alert_ids: Array<string | number> }): boolean {
  return c.alert_ids.some((id) => esIdIndex(String(id)) !== null)
}

/** Write-back takes ES notables only; a test stub standing in for ES
 *  (`[alerts] notable_update_url`) takes any id, as before 2.0.18. */
export function canWriteBack(c: { alert_ids: Array<string | number> }, stub: boolean): boolean {
  return stub ? c.alert_ids.length > 0 : isEsCluster(c)
}

/** Source index of a cluster whose run kept no index map: read off its ES ids. */
export function indexFromAlertIds(ids: Array<string | number>): string | null {
  for (const id of ids) {
    const idx = esIdIndex(String(id))
    if (idx) return idx
  }
  return null
}

/** The time window an archived run pulled its alerts with (2.0.18+ records),
 *  so an investigation from the reopened run gathers context over the same span.
 *  null for older records: the form keeps its own value. */
export function archiveWindow(payload: Record<string, unknown>): number | null {
  const w = Number(payload.window_minutes)
  return Number.isInteger(w) && w >= 1 && w <= 7 * 24 * 60 ? w : null
}

/** An archived triage record's payload ({clusters, total_clusters}) → the
 *  shape the page renders. The archive keeps no alert totals: they are summed
 *  from the clusters. */
export function archiveToResult(payload: Record<string, unknown>, runId: string): TriageBatchResponse {
  const clusters = (Array.isArray(payload.clusters) ? payload.clusters : []) as TriageCluster[]
  const total = clusters.reduce((n, c) => n + (Number(c.count) || 0), 0)
  return {
    run_id: runId,
    total_alerts: total,
    sampled_alerts: total,
    total_clusters: Number(payload.total_clusters ?? clusters.length) || clusters.length,
    scored_clusters: clusters.filter((c) => c.rated !== false).length,
    truncated: false,
    clusters,
    skipped_clusters: [],
  }
}

/** `label` is ES's own text (status · disposition, the grouping key); the page
 *  shows esStatePartLabel(), which uses our copy for ES's default ids. */
export interface EsStatePart {
  label: string; end: boolean; n: number
  status: string; status_label: string; disposition: string; disposition_label: string
}
/** One cluster's notables as ES has them now: distinct status · disposition
 *  with counts, plus how many ES returned nothing for. */
export interface EsClusterState { parts: EsStatePart[]; missing: number }

export function summarizeEsStates(
  ids: Array<string | number>,
  byId: Record<string, NotableState>,
): EsClusterState | null {
  const es = ids.map(String).filter((id) => esIdIndex(id) !== null)
  if (es.length === 0) return null
  const parts = new Map<string, EsStatePart>()
  let missing = 0
  for (const id of es) {
    const s = byId[id]
    if (!s) { missing += 1; continue }
    const label = [s.status_label || s.status, s.disposition_label].filter(Boolean).join(' · ')
    const p = parts.get(label) ?? {
      label, end: s.status_end, n: 0,
      status: s.status, status_label: s.status_label, disposition: s.disposition, disposition_label: s.disposition_label,
    }
    p.n += 1
    parts.set(label, p)
  }
  return { parts: [...parts.values()].sort((a, b) => b.n - a.n), missing }
}

export function esStatePartLabel(p: EsStatePart): string {
  return [esStatusLabel(p.status, p.status_label), p.disposition || p.disposition_label
    ? esDispositionLabel(p.disposition, p.disposition_label) : ''].filter(Boolean).join(' · ')
}

/* ── Write-back plan ──────────────────────────────────────────────────────── */

export interface WriteBackGroup { status: NotableStatus; ids: string[]; comment?: string; disposition?: string }
export interface WriteBackPlan {
  groups: WriteBackGroup[]
  /** Clusters with no disposition yet: never written (it would reset ES to New). */
  open: number
  /** Clusters whose alerts are not ES notables (real ES only). */
  notEs: number
  /** The run's dispositions have not loaded yet. */
  waiting?: boolean
}

/** What one write-back sends: clusters grouped by target ES status, ES ids only
 *  (any id on a stub). A cluster still open is left out, never written as New. */
export function planWriteBack(
  clusters: TriageCluster[],
  statusOf: (clusterId: string) => TriageStatus,
  opts: { loaded: boolean; stub: boolean },
): WriteBackPlan {
  // Before the run's dispositions load every cluster reads as open: send nothing.
  if (!opts.loaded) return { groups: [], open: 0, notEs: 0, waiting: true }
  const groups = new Map<NotableStatus, WriteBackGroup>()
  let open = 0, notEs = 0
  for (const c of clusters) {
    const st = statusOf(c.cluster_id)
    if (st === 'open') { open += 1; continue }
    if (!canWriteBack(c, opts.stub)) { notEs += 1; continue }
    const m = dispoToNotable(st)
    const g = groups.get(m.status) ?? { status: m.status, ids: [], comment: m.comment, disposition: m.disposition }
    g.ids.push(...c.alert_ids.map(String).filter((id) => opts.stub || esIdIndex(id) !== null))
    groups.set(m.status, g)
  }
  return { groups: [...groups.values()], open, notEs }
}

/** `?run=` (an auto-triage run) and `?archive=` (an archived record) both open
 *  a run; given both, the auto-triage run wins and the archive id is dropped. */
export function parseTriageSearch(s: Record<string, unknown>): { run?: string; archive?: string } {
  if (typeof s.run === 'string' && s.run) return { run: s.run }
  if (typeof s.archive === 'string' && s.archive) return { archive: s.archive }
  return {}
}

/** Apply an async result only while the page still shows the run it was
 *  started for (`current` reads the shown run's key at completion). */
export function onSameRun<T>(current: () => string | null, key: string | null, apply: (v: T) => void): (v: T) => void {
  return (v) => { if (current() === key) apply(v) }
}

export interface SavedRunHead { id: string; created_at: string; note: string; run_key?: string; legacy_keys?: boolean }

/** Saving a run writes it under its own run key. Saving the same run again
 *  updates that entry: first save time kept, an empty note keeps the old one,
 *  and a save from before 2.0.18 stays marked `legacy_keys` so its noise
 *  statistics still read its bare cluster-id marks. */
export function savedRunHead(prev: SavedRunHead | null, runId: string, note: string, now: string): SavedRunHead {
  return {
    id: runId,
    created_at: prev?.created_at ?? now,
    note: note || prev?.note || '',
    run_key: runId,
    ...(prev && (!prev.run_key || prev.legacy_keys) ? { legacy_keys: true } : {}),
  }
}

export interface WriteBackProgress { n: number; same: number; invalid: number; declined: number }

/** The write-back toast: what was written, left as is, skipped or held back.
 *  "Wrote N" leads only when something was written, or when nothing else is to
 *  be said (a clean run); on a failure the error itself is the lead. */
export function writeBackNote(
  t: Translate<TriageKey>, p: WriteBackProgress, skipped: string[], failed = false,
): string {
  const { n, same, invalid, declined } = p
  const quiet = same + invalid + declined === 0 && (failed || skipped.length === 0)
  return [
    ...(n > 0 || (quiet && !failed) ? [t(n === 1 ? 'writeBackEsOkOne' : 'writeBackEsOk', { n })] : []),
    ...(same > 0 ? [t(same === 1 ? 'writeBackEsUnchangedOne' : 'writeBackEsUnchanged', { n: same })] : []),
    ...skipped,
    ...(invalid > 0 ? [t(invalid === 1 ? 'writeBackEsSkippedInvalidOne' : 'writeBackEsSkippedInvalid', { n: invalid })] : []),
    ...(declined > 0 ? [t(declined === 1 ? 'writeBackEsReopenDeclinedOne' : 'writeBackEsReopenDeclined', { n: declined })] : []),
  ].join('; ')
}
type UpdateFn = (req: {
  event_ids: string[]; status: NotableStatus; comment?: string; disposition?: string; allow_reopen?: boolean
}) => Promise<{ count: number; unchanged: number; invalid: number; reopen_ids: string[] }>

/** Send a plan 100 ids a call. The first send never carries allow_reopen, so
 *  the backend's guard sees every id; the notables it holds back as reopens
 *  (reopen_ids) are sent again, just those, with allow_reopen after one
 *  confirm for all of them. `progress` is filled as calls land, so a caller that catches a
 *  failure can still say what was written. */
export async function sendWriteBack(
  groups: WriteBackGroup[],
  update: UpdateFn,
  confirmReopen: (n: number) => boolean,
  progress: WriteBackProgress,
): Promise<WriteBackProgress> {
  const held: Array<{ g: WriteBackGroup; ids: string[] }> = []
  const send = async (g: WriteBackGroup, ids: string[], allow: boolean) => {
    for (let i = 0; i < ids.length; i += 100) {
      const r = await update({
        event_ids: ids.slice(i, i + 100), status: g.status, comment: g.comment, disposition: g.disposition,
        ...(allow ? { allow_reopen: true } : {}),
      })
      progress.n += r.count
      progress.same += r.unchanged
      progress.invalid += r.invalid
      if (!allow && r.reopen_ids.length > 0) held.push({ g, ids: r.reopen_ids })
    }
  }
  for (const g of groups) await send(g, g.ids, false)
  const k = held.reduce((m, h) => m + h.ids.length, 0)
  if (k > 0) {
    if (confirmReopen(k)) for (const h of held) await send(h.g, h.ids, true)
    else progress.declined += k
  }
  return progress
}
