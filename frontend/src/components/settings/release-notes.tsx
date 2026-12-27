// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { HugeiconsIcon } from '@hugeicons/react'
import { AlertCircleIcon } from '@hugeicons/core-free-icons'

import { Markdown } from '@/components/markdown'
import { Alert, AlertDescription, AlertTitle } from '@/components/reui/alert'
import { useLang, useT } from '@/lib/i18n'
import { noteText, splitPrecautions, type ReleaseNote } from '@/lib/release-notes'
import { settingsCopy } from '@/locales/settings'

/**
 * 若干版本的更新说明，新的在前；各版的「升级前请注意」合并在最上面。
 * 更新后提示和更新记录里已经升级完了，传 `precautions={false}` 不再显示这一段；
 * 这时只有这一段的版本也不显示，免得只剩一个空标题；全都只有这一段时什么也不画
 * （说明是取到了的，不能说没取到）。
 */
export function ReleaseNotes({ notes, precautions = true }: { notes: ReleaseNote[]; precautions?: boolean }) {
  const t = useT(settingsCopy)
  const lang = useLang()
  const shown = notes
    .map((n) => ({ n, body: splitPrecautions(noteText(n, lang)).body }))
    .filter((v) => precautions || v.body)
  if (shown.length === 0 && notes.length > 0) return null
  if (shown.length === 0) return <p className="text-sm text-muted-foreground">{t('notesMissing')}</p>
  return (
    <div className="flex min-w-0 flex-col gap-4">
      {precautions && <Precautions notes={notes} />}
      {shown.map(({ n, body }) => {
        return (
          <div key={n.version} className="min-w-0">
            <p className="flex items-baseline gap-2 text-sm font-medium tabular-nums">
              {n.version}
              <span className="text-xs font-normal text-muted-foreground">{n.published_at.slice(0, 10)}</span>
            </p>
            {body && <Markdown className="wrap-anywhere [&_h3]:mt-2">{body}</Markdown>}
          </div>
        )
      })}
    </div>
  )
}

export function Precautions({ notes }: { notes: ReleaseNote[] }) {
  const t = useT(settingsCopy)
  const lang = useLang()
  const text = notes.map((n) => splitPrecautions(noteText(n, lang)).precautions).filter(Boolean).join('\n')
  if (!text) return null
  return (
    <Alert variant="warning">
      <HugeiconsIcon icon={AlertCircleIcon} strokeWidth={2} className="size-4" />
      <AlertTitle>{t('notesPrecautions')}</AlertTitle>
      <AlertDescription><Markdown className="wrap-anywhere">{text}</Markdown></AlertDescription>
    </Alert>
  )
}
