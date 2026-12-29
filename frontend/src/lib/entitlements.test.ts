// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import type { LicenseStatus, LicenseStatusCode } from '@/lib/api'
import { isBlocked, isUsable } from '@/lib/entitlements'

const lic = (status: LicenseStatusCode, granted = true): LicenseStatus =>
  ({ status, entitled: { mcp_server: granted } }) as LicenseStatus

describe('Enterprise feature locks', () => {
  it('locks a valid license that lost the license server past the grace period', () => {
    expect(isUsable(lic('heartbeat_lost'), 'mcp_server')).toBe(false)
    expect(isUsable(lic('grace'), 'mcp_server')).toBe(true)
  })

  it('otherwise follows the backend, and allows while the status is unknown', () => {
    expect(isUsable(lic('valid'), 'mcp_server')).toBe(true)
    expect(isUsable(lic('revoked', false), 'mcp_server')).toBe(false)
    expect(isUsable(null, 'mcp_server')).toBe(true)
  })

  it('explains a license that stopped working, but not a missing one', () => {
    for (const s of ['revoked', 'expired', 'heartbeat_lost', 'invalid'] as const) expect(isBlocked(lic(s))).toBe(true)
    for (const s of ['unactivated', 'valid', 'grace', 'expiring', 'unknown'] as const) expect(isBlocked(lic(s))).toBe(false)
    expect(isBlocked(null)).toBe(false)
  })
})
