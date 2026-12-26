// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { resultCountKey } from '@/lib/resultCount'
import { chatCopy } from '@/locales/chat'

const label = (lang: 'zh' | 'en', stats: boolean, n: number) =>
  chatCopy[lang][resultCountKey(stats, n)].replace('{n}', n.toLocaleString('en-US'))

describe('resultCountKey', () => {
  it('labels events and statistics rows, singular for one', () => {
    expect(label('en', false, 1)).toBe('1 event')
    expect(label('en', false, 1234)).toBe('1,234 events')
    expect(label('en', true, 1)).toBe('1 statistics row')
    expect(label('en', true, 2)).toBe('2 statistics rows')
    expect(label('zh', false, 2)).toBe('2 条事件')
    expect(label('zh', false, 1)).toBe('1 条事件')
    expect(label('zh', true, 2)).toBe('2 行统计结果')
    expect(label('en', false, 0)).toBe('0 events')
  })
})
