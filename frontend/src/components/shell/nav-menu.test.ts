// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { NAV_TABS } from './data'
import { isNavActive } from '@/components/shell/nav-active'

const head = (id: string) => NAV_TABS.find((g) => g.id === id)!.items[0]

describe('isNavActive', () => {
  it('lights the family head on its tab pages (nothing was highlighted there)', () => {
    expect(isNavActive('/license', head('settings'))).toBe(true)
    expect(isNavActive('/ai-settings', head('settings'))).toBe(true)
    expect(isNavActive('/notify', head('platform'))).toBe(true)
    expect(isNavActive('/alerts', head('posture'))).toBe(true)
  })

  it('does not light another family', () => {
    expect(isNavActive('/license', head('platform'))).toBe(false)
  })
})
