// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { setLang } from '@/lib/i18n'
import { getJson, LICENSE_BLOCKED_EVENT, resultFields, type ApiError } from './core'

// What the gate sends for a clock rollback (copilot_api_errors.ApiError.wrapping).
const rollback = {
  detail: 'License 无效：检测到系统时钟被回拨，请把时钟调回正确时间',
  code: 'license_invalid',
  params: {
    reason: '检测到系统时钟被回拨，请把时钟调回正确时间',
    reason_code: 'license_reason_clock_rollback',
    reason_params: {},
  },
}

function fail(body: object) {
  const text = JSON.stringify({ messages: [{ type: 'ERROR', text: `<class 'x'>: ${JSON.stringify(body)}` }] })
  vi.stubGlobal('fetch', vi.fn(async () => new Response(text, { status: 500 })))
}

async function caught(): Promise<ApiError> {
  try {
    await getJson('copilot_triage')
  } catch (e) {
    return e as ApiError
  }
  throw new Error('expected a rejection')
}

describe('makeApiError', () => {
  const dispatchEvent = vi.fn()
  beforeEach(() => {
    vi.stubGlobal('window', { location: { pathname: '/en-US/app/x', port: '8000', protocol: 'http:' }, dispatchEvent })
    vi.stubGlobal('document', { cookie: '' })
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    dispatchEvent.mockReset()
  })

  it('a license-blocked error keeps its coded message (zh) instead of an empty one', async () => {
    setLang('zh')
    fail(rollback)
    const err = await caught()
    expect(err.licenseBlocked).toBe(true)
    expect(err.message).toBe(rollback.detail)
    // the shell banner still fires
    expect(dispatchEvent.mock.calls.some(([ev]) => (ev as Event).type === LICENSE_BLOCKED_EVENT)).toBe(true)
  })

  it('renders the same error in English, reason included', async () => {
    setLang('en')
    fail(rollback)
    const err = await caught()
    expect(err.message).toBe('The license is invalid: the system clock was set back. Set it to the correct time')
  })

  it('an unknown raw reason is shown as-is', async () => {
    setLang('en')
    fail({ detail: 'License 无效：weird', code: 'license_invalid', params: { reason: 'weird' } })
    expect((await caught()).message).toBe('The license is invalid: weird')
  })
})

describe('resultFields', () => {
  it('marks a chat result row and passes its SPL; nothing for other docs', () => {
    expect(resultFields(undefined)).toEqual({})
    expect(resultFields(null)).toEqual({ from_result: '1' }) // SPL unknown: the backend fails closed
    expect(resultFields('')).toEqual({ from_result: '1' })
    expect(resultFields('index=x | rename user AS who')).toEqual({
      from_result: '1',
      result_spl: 'index=x | rename user AS who',
    })
  })
})
