// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it, vi } from 'vitest'

vi.mock('./core', () => ({
  getLocale: () => 'en',
  parseJson: (s: string) => JSON.parse(s),
  readEntry: (x: unknown) => x,
  postForm: vi.fn(),
  resultFields: () => ({}),
}))

import { postForm } from './core'
import { reportIncident } from './incident'
import { investigate } from './investigate'

describe('mask_hints round trip', () => {
  it('the conclusion keeps mask_hints and the incident report posts them back', async () => {
    const post = vi.mocked(postForm)
    post.mockResolvedValueOnce({
      analysis: JSON.stringify({ summary: 'jchen logged in', mask_hints: [['j***n', 'jchen']] }),
    } as never)
    const r = await investigate({ index: 'auth', alert: { user: 'jchen' } })
    expect(r.mask_hints).toEqual([['j***n', 'jchen']])

    post.mockResolvedValueOnce({ title: 't', markdown: '', exec_summary: '' } as never)
    await reportIncident({ alert: { user: 'jchen' }, investigation: r as unknown as Record<string, unknown> })
    const fields = post.mock.calls[1][1] as Record<string, string>
    expect(JSON.parse(fields.investigation).mask_hints).toEqual([['j***n', 'jchen']])
    // the report (and its exec summary / Feishu card) is rendered in the UI language
    expect(['zh', 'en']).toContain(fields.lang)
  })
})
