// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { noteText, splitPrecautions } from './release-notes'

const note = { version: '2.0.1', published_at: '2026-01-01T00:00:00Z', notes_zh: '中文', notes_en: '' }

describe('release notes', () => {
  it('falls back to the other language', () => {
    expect(noteText(note, 'en')).toBe('中文')
    expect(noteText({ ...note, notes_en: 'English' }, 'en')).toBe('English')
    expect(noteText({ ...note, notes_en: 'English' }, 'zh')).toBe('中文')
  })

  it.each([['升级前请注意', '新增'], ['Before you upgrade', 'New']])('takes "%s" out of the body', (head, next) => {
    expect(splitPrecautions(`### ${head}\n\n- a\n\n### ${next}\n\n- b`))
      .toEqual({ precautions: '- a', body: `### ${next}\n\n- b` })
    expect(splitPrecautions(`### ${next}\n\n- b\n\n### ${head}\n\n- a`))
      .toEqual({ precautions: '- a', body: `### ${next}\n\n- b` })
  })

  it('leaves notes without that section alone', () => {
    expect(splitPrecautions('- a\n- b')).toEqual({ precautions: '', body: '- a\n- b' })
  })
})
