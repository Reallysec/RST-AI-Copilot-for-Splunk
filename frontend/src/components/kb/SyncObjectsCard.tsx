// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 「同步 Splunk 对象」卡 —— 处置手册页文档库顶上。默认收起：这一页的主操作是
 * 「上传」，同步是管理员偶尔做一次的事。收起时标题行就带着上次同步时间和定时
 * 状态；展开后勾对象类型 → 立即同步 → 计数。清除只删 source=splunk_object
 * 的条目，手动上传的不动。
 */
import { useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { ChevronDownIcon, Delete02Icon, RefreshCwIcon } from '@hugeicons/core-free-icons'
import { toast } from 'sonner'

import { GatedButton } from '@/components/gated-button'
import { Alert, AlertDescription } from '@/components/reui/alert'
import { Frame, FramePanel } from '@/components/reui/frame'
import { Checkbox } from '@/components/ui/checkbox'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'
import { Label } from '@/components/ui/label'
import { api, type ApiError } from '@/lib/api'
import { KB_SYNC_KINDS, type KbSyncKind, type KbSyncStatus } from '@/lib/api/kb'
import { useT } from '@/lib/i18n'
import { cn } from '@/lib/utils'
import { kbCopy, type KbKey } from '@/locales/kb'

export function SyncObjectsCard({
  status,
  onSynced,
  formatWhen,
}: {
  status: KbSyncStatus | null
  onSynced: () => void
  formatWhen: (iso: string | null) => string
}) {
  const t = useT(kbCopy)
  const [kinds, setKinds] = useState<KbSyncKind[]>([...KB_SYNC_KINDS])
  const [running, setRunning] = useState(false)
  const [last, setLast] = useState<string | null>(null)

  async function run() {
    if (kinds.length === 0) {
      toast.error(t('syncNoKinds'))
      return
    }
    setRunning(true)
    try {
      const r = await api.kbSyncObjects(kinds)
      const msg = t('syncResult', {
        added: r.added,
        updated: r.updated,
        unchanged: r.unchanged,
        removed: r.removed,
        ms: r.elapsed_ms,
      })
      setLast(msg)
      toast.success(msg)
      onSynced()
    } catch (e) {
      toast.error((e as ApiError).message)
    } finally {
      setRunning(false)
    }
  }

  async function clear() {
    if (!window.confirm(t('syncConfirmClear'))) return
    try {
      // A failed clear answers cleared=false, not an error.
      const r = await api.kbClearObjects()
      if (!r.cleared) throw new Error(t('syncErrClear'))
      toast.success(t('syncOkCleared'))
      setLast(null)
      onSynced()
    } catch (e) {
      toast.error((e as ApiError).message || t('syncErrClear'))
    }
  }

  const lastIso = status?.last_ts ? new Date(status.last_ts * 1000).toISOString() : null

  return (
    <Frame className="w-full">
      <Collapsible>
      <FramePanel className="p-5!">
        <h3 className="text-sm font-medium">
          <CollapsibleTrigger
            data-testid="kb-sync-toggle"
            className="group/sync flex w-full flex-wrap items-center gap-x-3 gap-y-1 text-start"
          >
            <HugeiconsIcon
              icon={ChevronDownIcon}
              strokeWidth={2}
              aria-hidden="true"
              className="size-4 shrink-0 text-muted-foreground transition-transform group-aria-expanded/sync:rotate-180"
            />
            {t('syncTitle')}
            <span className="ms-auto font-mono text-xs font-normal text-muted-foreground">
              {lastIso ? t('syncLast', { when: formatWhen(lastIso) }) : t('syncLastNever')}
            </span>
          </CollapsibleTrigger>
        </h3>
        <CollapsibleContent className="flex flex-col gap-4 pt-4">
        <p className="text-xs text-muted-foreground">{t('syncDesc')}</p>

        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {KB_SYNC_KINDS.map((k) => {
            const id = `kb-sync-${k}`
            const checked = kinds.includes(k)
            return (
              <Label key={k} htmlFor={id} className="flex items-center gap-2 text-sm font-normal">
                <Checkbox
                  id={id}
                  checked={checked}
                  onCheckedChange={(v) =>
                    setKinds((prev) => (v ? [...prev, k] : prev.filter((x) => x !== k)))
                  }
                />
                {t(`syncKind_${k}` as KbKey)}
              </Label>
            )
          })}
        </div>

        {last && (
          <Alert variant="success">
            <AlertDescription>{last}</AlertDescription>
          </Alert>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <GatedButton gate="admin" variant="outline" onClick={() => void run()} disabled={running}>
            <HugeiconsIcon
              icon={RefreshCwIcon}
              strokeWidth={2}
              aria-hidden="true"
              className={cn('size-4', running && 'animate-spin')}
            />
            {running ? t('syncRunning') : t('syncNow')}
          </GatedButton>
          <GatedButton gate="admin" variant="ghost" onClick={() => void clear()} disabled={running}>
            <HugeiconsIcon icon={Delete02Icon} strokeWidth={2} aria-hidden="true" className="size-4" />
            {t('syncClear')}
          </GatedButton>
          <span className="ms-auto font-mono text-xs text-muted-foreground">
            {status?.scheduled
              ? t('syncScheduledOn', { h: status.interval_hours })
              : t('syncScheduledOff')}
          </span>
        </div>
        </CollapsibleContent>
      </FramePanel>
      </Collapsible>
    </Frame>
  )
}
