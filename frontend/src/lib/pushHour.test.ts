// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { pushNextDayBoundary } from './pushHour'

const JAN = new Date(Date.UTC(2026, 0, 15, 12))
const JUL = new Date(Date.UTC(2026, 6, 15, 12))

describe('pushNextDayBoundary', () => {
  it('flags an hour before the local time of UTC midnight', () => {
    expect(pushNextDayBoundary(7, 'Asia/Shanghai', JAN)).toBe('08:00')
    expect(pushNextDayBoundary(0, 'Asia/Shanghai', JAN)).toBe('08:00')
    expect(pushNextDayBoundary(8, 'Asia/Shanghai', JAN)).toBeNull()
    expect(pushNextDayBoundary(9, 'Asia/Shanghai', JAN)).toBeNull()
  })

  it('handles half-hour offsets', () => {
    expect(pushNextDayBoundary(5, 'Asia/Kolkata', JAN)).toBe('05:30')
    expect(pushNextDayBoundary(6, 'Asia/Kolkata', JAN)).toBeNull()
  })

  it('follows DST', () => {
    expect(pushNextDayBoundary(1, 'Europe/Berlin', JAN)).toBeNull() // UTC+1: boundary 01:00
    expect(pushNextDayBoundary(0, 'Europe/Berlin', JAN)).toBe('01:00')
    expect(pushNextDayBoundary(1, 'Europe/Berlin', JUL)).toBe('02:00') // UTC+2
  })

  it('never flags UTC or zones behind it', () => {
    for (const h of [0, 12, 23]) {
      expect(pushNextDayBoundary(h, 'UTC', JAN)).toBeNull()
      expect(pushNextDayBoundary(h, 'America/New_York', JUL)).toBeNull()
    }
  })

  it('ignores a tz the browser cannot resolve', () => {
    expect(pushNextDayBoundary(0, 'Not/AZone', JAN)).toBeNull()
    expect(pushNextDayBoundary(0, '', JAN)).toBeNull()
  })
})
