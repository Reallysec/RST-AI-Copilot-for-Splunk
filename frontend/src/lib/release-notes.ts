// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { Lang } from '@/lib/i18n'

/** 一个版本的更新说明；清单和安装包里是同一份（bin/copilot_release_notes.py）。 */
export type ReleaseNote = { version: string; published_at: string; notes_zh: string; notes_en: string }

const PRECAUTIONS = /^### +(?:升级前请注意|Before you upgrade)[ \t]*$/m

/** 按界面语言取，缺一种时用另一种。 */
export function noteText(n: ReleaseNote, lang: Lang): string {
  return (lang === 'zh' ? n.notes_zh || n.notes_en : n.notes_en || n.notes_zh).trim()
}

/** 把「升级前请注意」那一节从正文里分出来，好合并放到最上面。 */
export function splitPrecautions(text: string): { precautions: string; body: string } {
  const m = PRECAUTIONS.exec(text)
  if (!m) return { precautions: '', body: text.trim() }
  const rest = text.slice(m.index + m[0].length)
  const next = rest.search(/^### /m)
  const end = next < 0 ? rest.length : next
  return {
    precautions: rest.slice(0, end).trim(),
    body: `${text.slice(0, m.index).trimEnd()}\n\n${rest.slice(end)}`.trim(),
  }
}
