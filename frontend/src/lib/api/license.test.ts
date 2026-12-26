// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'
import { heartbeatStale, statusOf } from './license'

const base = { installed: 'true', valid: 'true', in_offline_grace: 'true', days_remaining: '364' }

describe('license statusOf', () => {
  it('fresh heartbeat inside the grace window is valid, not grace', () => {
    expect(statusOf({ ...base, last_heartbeat_ok_at: new Date().toISOString() })).toBe('valid')
  })
  it('heartbeat older than 24h → grace', () => {
    const old = new Date(Date.now() - 25 * 3600 * 1000).toISOString()
    expect(statusOf({ ...base, last_heartbeat_ok_at: old })).toBe('grace')
  })
  it('never heart-beated → grace', () => {
    expect(statusOf({ ...base, last_heartbeat_ok_at: null })).toBe('grace')
  })
  it('online license past offline grace (gate blocks) → heartbeat_lost, not valid', () => {
    const s = statusOf({ ...base, in_offline_grace: 'false', last_heartbeat_ok_at: null })
    expect(s).toBe('heartbeat_lost')
    expect(s).not.toBe('valid')
  })
  it('healthy air-gapped offline license (never phones home) → valid, not grace', () => {
    expect(statusOf({ ...base, activation_mode: 'offline', last_heartbeat_ok_at: null })).toBe('valid')
  })
  it('expiring only in the last 7 days, not right after a 30-day issue', () => {
    const fresh = { ...base, last_heartbeat_ok_at: new Date().toISOString() }
    expect(statusOf({ ...fresh, days_remaining: '29' })).toBe('valid')
    expect(statusOf({ ...fresh, days_remaining: '7' })).toBe('valid')
    expect(statusOf({ ...fresh, days_remaining: '6' })).toBe('expiring')
    expect(statusOf({ ...fresh, days_remaining: '0' })).toBe('expiring')
  })
  it('heartbeatStale handles garbage', () => {
    expect(heartbeatStale('not a date')).toBe(true)
    expect(heartbeatStale('')).toBe(true)
  })
})
