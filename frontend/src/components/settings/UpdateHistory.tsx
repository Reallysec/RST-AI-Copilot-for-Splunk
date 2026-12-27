// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { useEffect, useState } from 'react'
import { HugeiconsIcon } from '@hugeicons/react'
import { ChevronDownIcon, LinkSquare02Icon } from '@hugeicons/core-free-icons'

import { api } from '@/lib/api'
import type { UpdateHistory as History, UpdateRecord } from '@/lib/api/settings'
import { uiLocale, useT } from '@/lib/i18n'
import { apiErrorMessage } from '@/locales/errors'
import { settingsCopy } from '@/locales/settings'
import { SettingsCard } from '@/components/settings/settings-card'
import { ReleaseNotes } from '@/components/settings/release-notes'
import { Badge } from '@/components/reui/badge'
import { Button } from '@/components/ui/button'
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible'

const ALL_RELEASES = 'https://github.com/Reallysec/RST-AI-Copilot-for-Splunk/releases'

const RESULT = {
  success: { variant: 'success-light', label: 'historySuccess' },
  failed: { variant: 'destructive-light', label: 'historyFailed' },
  rolled_back: { variant: 'warning-light', label: 'historyRolledBack' },
} as const

/** 更新记录：最近三次更新，第一条展开。没有记录时列当前及之前共三个版本的说明。 */
export function UpdateHistory() {
  const t = useT(settingsCopy)
  const [h, setH] = useState<History | null>(null)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    api.updateHistory().then(setH, (e) => setErr(e instanceof Error ? e.message : String(e)))
  }, [])

  return (
    <SettingsCard
      title={t('historyTitle')}
      footer={
        <Button
          variant="outline" size="sm" className="w-fit rounded-full"
          render={<a href={ALL_RELEASES} target="_blank" rel="noopener noreferrer" />}
        >
          {t('historyAll')}
          <HugeiconsIcon icon={LinkSquare02Icon} strokeWidth={2} className="size-3.5" />
        </Button>
      }
    >
      <div className="divide-y" data-testid="update-history">
        {err && <p role="alert" className="p-4 text-sm text-destructive">{err}</p>}
        {!h && !err && <p className="p-4 text-sm text-muted-foreground">…</p>}
        {h?.records.map((r, i) => <RecordRow key={`${r.at}-${r.to}`} record={r} latest={i === 0} />)}
        {h && h.records.length === 0 && <div className="p-4"><ReleaseNotes notes={h.recent} precautions={false} /></div>}
      </div>
    </SettingsCard>
  )
}

function RecordRow({ record: r, latest }: { record: UpdateRecord; latest: boolean }) {
  const t = useT(settingsCopy)
  const result = RESULT[r.result]
  return (
    <Collapsible defaultOpen={latest}>
      <CollapsibleTrigger className="group/record flex w-full items-center gap-3 p-4 text-left text-sm">
        <span className="font-medium tabular-nums">{t('historyFromTo', { from: r.from, to: r.to })}</span>
        <Badge size="sm" variant={result.variant}>{t(result.label)}</Badge>
        <span className="ml-auto text-xs text-muted-foreground tabular-nums">
          {new Date(r.at * 1000).toLocaleString(uiLocale(), { dateStyle: 'medium', timeStyle: 'short' })}
        </span>
        <HugeiconsIcon
          icon={ChevronDownIcon} strokeWidth={2} aria-hidden="true"
          className="size-4 shrink-0 text-muted-foreground transition-transform group-aria-expanded/record:rotate-180"
        />
      </CollapsibleTrigger>
      <CollapsibleContent className="flex flex-col gap-3 px-4 pb-4">
        <p className="text-xs text-muted-foreground">
          {t('historyMeta', { user: r.user || '—', method: t(r.method === 'online' ? 'historyOnline' : 'historyPackage') })}
        </p>
        {r.result === 'failed' && (
          <p className="text-sm text-destructive wrap-anywhere">
            {apiErrorMessage({ detail: r.error, code: r.error_code, params: r.error_params })}
          </p>
        )}
        {/* 只有最近一次的结果说的是现在；更早的那几条之后又更新过。 */}
        {latest && r.result !== 'success' && (
          <p className="text-sm">{t('historyStill', { version: r.result === 'failed' ? r.from : r.to })}</p>
        )}
        {/* 「升级前请注意」只在最新一条失败、还停在原版本时有用：再升级时还要照做。 */}
        {r.result !== 'rolled_back' && <ReleaseNotes notes={r.notes} precautions={latest && r.result === 'failed'} />}
      </CollapsibleContent>
    </Collapsible>
  )
}
