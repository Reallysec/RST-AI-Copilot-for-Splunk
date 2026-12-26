// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { interpolate } from '@/lib/i18n'
import { invWriteBackNote } from '@/lib/invWriteBackNote'
import { dialogsCopy, type DialogsKey } from '@/locales/dialogs'

const tr = (lang: 'zh' | 'en') => (k: DialogsKey, v?: Record<string, string | number>) =>
  interpolate(dialogsCopy[lang][k] ?? dialogsCopy.zh[k], v)

describe('investigation write-back note', () => {
  it('leads with the count only when something was written or nothing else happened', () => {
    const en = tr('en')
    expect(invWriteBackNote(en, 1, 0, 0)).toBe('Wrote back 1')
    expect(invWriteBackNote(en, 0, 0, 0)).toBe('Wrote back 0')
    expect(invWriteBackNote(en, 0, 0, 1)).toBe('1 is resolved or closed in ES and was left as it is')
    expect(invWriteBackNote(en, 0, 2, 0)).toBe('2 were not ES notable IDs and were not sent to ES')
    expect(invWriteBackNote(en, 1, 0, 1)).toBe('Wrote back 1; 1 is resolved or closed in ES and was left as it is')
  })

  it('zh: a declined reopen alone is not "已写回 0 条"', () => {
    expect(invWriteBackNote(tr('zh'), 0, 0, 1)).toBe('1 条在 ES 里已结束，没有重新打开')
  })
})
