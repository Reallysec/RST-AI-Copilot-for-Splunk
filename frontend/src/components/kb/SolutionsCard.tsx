// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { Delete02Icon, PlayIcon, RefreshCwIcon } from '@hugeicons/core-free-icons'
import { useNavigate } from '@tanstack/react-router'
import { toast } from 'sonner'

import { api, type ApiError, type Solution } from '@/lib/api'
import { setPending } from '@/lib/history'
import { useT, type Translate, uiLocale } from '@/lib/i18n'
import { kbCopy, type KbKey } from '@/locales/kb'
import { commonCopy, type CommonKey } from '@/locales/common'
import { GatedButton } from '@/components/gated-button'
import { useGate } from '@/lib/gate'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Badge } from '@/components/reui/badge'
import {
  AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription,
  AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Frame, FrameHeader, FramePanel } from '@/components/reui/frame'
import { HintTip } from '@/components/hint-tip'
import { Button } from '@/components/ui/button'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { Skeleton } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'

/*
 * 解法库 —— NL→SPL 跑出过数据的 (问题, index, SPL)，自动入库、自动作 few-shot。
 * 这页只做「看 / 停用 / 删 / 拿去首页再跑一次」；写入发生在首页预览有结果时，
 * 退役发生在点踩时，这里不重复那两条路。
 */

function relative(ts: number | null, t: Translate<KbKey>, c: Translate<CommonKey>): string {
  if (!ts) return t('solNever')
  const mins = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60))
  if (mins < 1) return c('justNow')
  if (mins < 60) return c('minutesAgo', { n: mins })
  if (mins < 60 * 24) return c('hoursAgo', { n: Math.round(mins / 60) })
  return new Date(ts * 1000).toLocaleDateString(uiLocale())
}

export function SolutionsCard() {
  const t = useT(kbCopy)
  const writeGate = useGate('write')
  const c = useT(commonCopy)
  const navigate = useNavigate()
  const [rows, setRows] = useState<Solution[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [deleting, setDeleting] = useState<Solution | null>(null)

  async function load() {
    setLoading(true)
    setError(null)
    try {
      setRows(await api.solutionsList())
    } catch (e) {
      setError((e as ApiError).message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect -- one-shot initial fetch
    void load()
  }, [])

  async function toggle(row: Solution) {
    const next = !row.enabled
    setRows((rs) => rs?.map((r) => (r.key === row.key ? { ...r, enabled: next } : r)) ?? rs)
    try {
      await api.solutionToggle(row.key, next)
      // Re-enabling clears the rejection on the server; show that now.
      if (next) setRows((rs) => rs?.map((r) => (r.key === row.key ? { ...r, reject_reason: '' } : r)) ?? rs)
    } catch (e) {
      setRows((rs) => rs?.map((r) => (r.key === row.key ? { ...r, enabled: !next } : r)) ?? rs)
      toast.error((e as ApiError).message)
    }
  }

  async function remove(row: Solution) {
    try {
      // ok=false (not an error) when the delete failed: keep the row.
      const r = await api.solutionDelete(row.key)
      if (!r.ok) throw new Error(t('errDelete'))
      setRows((rs) => rs?.filter((r) => r.key !== row.key) ?? rs)
    } catch (e) {
      toast.error((e as ApiError).message || t('errDelete'))
    }
  }

  function tryOnHome(row: Solution) {
    // 走首页的「常用查询」通道：带着 SPL 过去，首页不再调模型直接执行。
    setPending({ question: row.question, index: row.index || null, dsl: { spl: row.spl } })
    void navigate({ to: '/' })
  }

  const enabled = rows?.filter((r) => r.enabled).length ?? 0

  return (
    <Frame>
      {/* No title: the active tab already says 解法库 / Solutions. How rows get
          here (and that they are reused) is implicit behaviour, so it sits in the hint. */}
      <FrameHeader className="flex-row flex-wrap items-center gap-2">
        {rows && (
          <Badge size="sm" variant="secondary">
            {t('solCount', { n: rows.length, enabled })}
          </Badge>
        )}
        <HintTip text={t('solDesc')} />
        <div className="ms-auto flex items-center gap-2">
          <Button variant="ghost" size="icon-sm" onClick={() => void load()} disabled={loading} title={c('refresh')} aria-label={c('refresh')}>
            <HugeiconsIcon icon={RefreshCwIcon} strokeWidth={2} className="size-3.5" />
          </Button>
        </div>
      </FrameHeader>
      <FramePanel className="p-0">
        {error && (
          <Alert variant="destructive" className="m-4">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}
        {!rows && !error && (
          <div className="space-y-2 p-4">
            <Skeleton className="h-5 w-full" />
            <Skeleton className="h-5 w-3/4" />
          </div>
        )}
        {rows && rows.length === 0 && (
          <Empty className="py-10">
            <EmptyHeader>
              <EmptyTitle>{t('solEmptyTitle')}</EmptyTitle>
              <EmptyDescription>{t('solEmptyDesc')}</EmptyDescription>
            </EmptyHeader>
          </Empty>
        )}
        {rows && rows.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('solColQuestion')}</TableHead>
                <TableHead>index</TableHead>
                <TableHead>SPL</TableHead>
                <TableHead className="text-right">{t('solColHits')}</TableHead>
                <TableHead className="text-right">{t('solColUses')}</TableHead>
                <TableHead>{t('solColLastUsed')}</TableHead>
                <TableHead className="text-right">{t('solColEnabled')}</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r) => (
                <TableRow key={r.key} className={r.enabled ? undefined : 'opacity-60'}>
                  <TableCell className="max-w-[28ch] whitespace-normal">
                    {r.question}
                    {r.reject_reason && (
                      <span className="ms-2 text-xs text-muted-foreground">({r.reject_reason})</span>
                    )}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{r.index || '—'}</TableCell>
                  <TableCell className="max-w-[40ch] whitespace-normal font-mono text-xs" title={r.spl}>
                    {r.spl.length > 120 ? `${r.spl.slice(0, 120)}…` : r.spl}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{r.hits}</TableCell>
                  <TableCell className="text-right tabular-nums">{r.use_count}</TableCell>
                  <TableCell className="text-xs text-muted-foreground">{relative(r.last_used, t, c)}</TableCell>
                  <TableCell className="text-right">
                    {/* solution_toggle needs write: a viewer saw a live switch that
                        flipped, 403'd and flipped back. */}
                    <Switch
                      checked={r.enabled}
                      disabled={!writeGate.allowed}
                      title={writeGate.reason || undefined}
                      onCheckedChange={() => void toggle(r)}
                      aria-label={t('solColEnabled')}
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    <span className="inline-flex gap-1">
                      <Button variant="ghost" size="icon-sm" title={t('solTryHome')} aria-label={t('solTryHome')} onClick={() => tryOnHome(r)}>
                        <HugeiconsIcon icon={PlayIcon} strokeWidth={2} className="size-3.5" />
                      </Button>
                      <GatedButton
                        gate="admin"
                        variant="ghost"
                        size="icon-sm"
                        title={c('delete')}
                        aria-label={c('delete')}
                        className="text-muted-foreground hover:text-destructive"
                        onClick={() => setDeleting(r)}
                      >
                        <HugeiconsIcon icon={Delete02Icon} strokeWidth={2} className="size-3.5" />
                      </GatedButton>
                    </span>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </FramePanel>
      <AlertDialog open={deleting !== null} onOpenChange={(v) => !v && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('solConfirmDelete', { q: deleting?.question ?? '' })}</AlertDialogTitle>
            <AlertDialogDescription>{t('solConfirmDeleteBody')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{c('cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={() => { if (deleting) void remove(deleting) }}>
              {c('delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Frame>
  )
}
