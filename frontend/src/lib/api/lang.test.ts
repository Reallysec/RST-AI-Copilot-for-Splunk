// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { setLang } from '@/lib/i18n'
import { investigate } from './investigate'
import { triageBatch } from './triage'

/* AI prose follows the Copilot UI language (rst.uiPrefs), not the Splunk URL
   locale: an English Splunk (/en-US/) with the Copilot UI in Chinese must ask
   for Chinese, and the reverse. */
const sent: URLSearchParams[] = []

beforeEach(() => {
  sent.length = 0
  vi.stubGlobal('window', { location: { pathname: '/en-US/app/x', port: '8000', protocol: 'http:' }, dispatchEvent: vi.fn() })
  vi.stubGlobal('document', { cookie: '' })
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    // only the LLM handler POSTs, not the form-key / license lookups around them
    if (/admin\/copilot_(investigate|triage)/.test(url)) sent.push(new URLSearchParams(String(init?.body)))
    const content = { analysis: '{}', result: '{}' }
    return new Response(JSON.stringify({ entry: [{ name: 'x', content }] }), { status: 200 })
  }))
})
afterEach(() => {
  vi.unstubAllGlobals()
  setLang('zh')
})

describe('request lang = UI language', () => {
  it('zh UI on an en-US Splunk asks for Chinese', async () => {
    setLang('zh')
    await investigate({ index: 'main', alert: {} })
    expect(sent[0].get('lang')).toBe('zh')
  })

  it('en UI asks for English', async () => {
    setLang('en')
    await investigate({ index: 'main', alert: {} }).catch(() => undefined)
    await triageBatch({}).catch(() => undefined)
    expect(sent.map((p) => p.get('lang'))).toEqual(['en', 'en'])
  })
})
