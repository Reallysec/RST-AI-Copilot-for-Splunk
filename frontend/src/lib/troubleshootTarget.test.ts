// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'
import { checkRowTarget } from './troubleshootTarget'

describe('checkRowTarget', () => {
  it('offers only rows with a problem to look into', () => {
    expect(checkRowTarget('scheduler_skipped', 'top_skipped', { savedsearch: 'A', count: 3 })).toEqual({ flow: 'alert', savedsearch: 'A' })
    expect(checkRowTarget('ingest_freshness', 'sourcetypes', { sourcetype: 's', verdict: 'fail' })).toEqual({ flow: 'data', sourcetype: 's' })
    expect(checkRowTarget('ingest_freshness', 'sourcetypes', { sourcetype: 's', verdict: 'ok' })).toBeNull()
    expect(checkRowTarget('disk_space', 'mounts', { mount: '/' })).toBeNull()
  })
})
