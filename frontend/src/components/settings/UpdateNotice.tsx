// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'

import { api } from '@/lib/api'
import type { UpdateHistory } from '@/lib/api/settings'
import { useT } from '@/lib/i18n'
import { settingsCopy } from '@/locales/settings'
import { useIsAdmin } from '@/lib/gate'
import { ReleaseNotes } from '@/components/settings/release-notes'
import { Button } from '@/components/ui/button'
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog'

const RETRY_MS = [5_000, 15_000, 30_000, 60_000]

/** 更新后管理员第一次进来看到的说明。任意一位管理员点「知道了」，所有管理员都不再显示；
    只是关掉窗口的，下次进来还会看到。 */
export function UpdateNotice() {
  const t = useT(settingsCopy)
  const isAdmin = useIsAdmin()
  const ok = useRef<HTMLButtonElement>(null)
  const [notice, setNotice] = useState<UpdateHistory['notice']>(null)

  useEffect(() => {
    if (!isAdmin) return
    let live = true
    let timer: number | undefined
    // 更新后 Splunk 刚重启，KV Store 可能还没就绪：隔一会儿再试几次，仍读不到就等下次进来。
    const load = (delays: number[]) => {
      api.updateHistory().then(
        (h) => { if (live) setNotice(h.notice) },
        () => { if (live && delays.length) timer = window.setTimeout(() => load(delays.slice(1)), delays[0]) },
      )
    }
    load(RETRY_MS)
    return () => { live = false; window.clearTimeout(timer) }
  }, [isAdmin])

  if (!notice || !isAdmin) return null

  async function acknowledge(to: string) {
    setNotice(null)
    try {
      await api.updateAcknowledge(to)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open) setNotice(null) }}>
      <DialogContent initialFocus={ok} className="flex max-h-[85vh] flex-col sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t('noticeTitle', { from: notice.from, to: notice.to })}</DialogTitle>
          <DialogDescription>{t('noticeDesc')}</DialogDescription>
        </DialogHeader>
        <div tabIndex={0} role="region" aria-label={t('notesTitle')} className="min-h-0 flex-1 overflow-y-auto pr-1">
          <ReleaseNotes notes={notice.notes} precautions={false} />
        </div>
        <DialogFooter>
          <Button ref={ok} className="rounded-full" onClick={() => void acknowledge(notice.to)}>{t('noticeOk')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
