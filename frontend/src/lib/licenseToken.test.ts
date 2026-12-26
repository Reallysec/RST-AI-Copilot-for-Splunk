// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'
import { extractToken, readLicBundle } from './licenseToken'

const A = 'a'.repeat(24)
const B = 'b'.repeat(30)
const TOKEN = `${A}.${B}`

describe('extractToken', () => {
  it('returns empty for empty / whitespace input', () => {
    expect(extractToken('')).toBe('')
    expect(extractToken('   \n ')).toBe('')
  })

  it('reads the JSON wrapper keys', () => {
    expect(extractToken(JSON.stringify({ license_token: TOKEN }))).toBe(TOKEN)
    expect(extractToken(JSON.stringify({ license_key: TOKEN }))).toBe(TOKEN)
    expect(extractToken(JSON.stringify({ token: TOKEN }))).toBe(TOKEN)
  })

  it('ignores non-string JSON values and falls back to the scan', () => {
    expect(extractToken(JSON.stringify({ license_token: 42, note: TOKEN }))).toBe(TOKEN)
  })

  it('picks the token out of a labelled raw delivery', () => {
    expect(extractToken(`# issued 2026-01-01\nToken: ${TOKEN}\n`)).toBe(TOKEN)
  })

  it('prefers the longest candidate when several appear', () => {
    const long = `${A}.${'c'.repeat(80)}`
    expect(extractToken(`${TOKEN}\n${long}\n`)).toBe(long)
  })

  it('returns empty when nothing looks like a token', () => {
    expect(extractToken('这不是一个 license 文件')).toBe('')
    expect(extractToken('short.short')).toBe('')
  })
})

describe('readLicBundle', () => {
  const bundle = {
    fmt: 'rstlic-offline-bundle', v: 1, license_id: 'L-1', app_id: 'rst_splunk_ai_copilot',
    bound_fingerprint: 'ab'.repeat(32), expires_at: '2027-10-06T00:00:00Z', token: TOKEN, sha256: 'x',
  }

  it('reads the display header of a .lic bundle (BOM tolerated)', () => {
    expect(readLicBundle('\uFEFF' + JSON.stringify(bundle, null, 2))).toEqual({
      licenseId: 'L-1', expiresAt: '2027-10-06', offline: true,
    })
  })

  it('returns null for anything that is not a bundle', () => {
    expect(readLicBundle(TOKEN)).toBeNull()
    expect(readLicBundle(JSON.stringify({ token: TOKEN }))).toBeNull()
    expect(readLicBundle('null')).toBeNull()
  })
})
