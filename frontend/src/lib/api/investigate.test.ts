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
import { investigate, investigateFollowup, type InvestigateResponse } from './investigate'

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

describe('investigateFollowup', () => {
  const post = vi.mocked(postForm)
  const answer = { analysis: JSON.stringify({ summary: 'yes', followup_question: 'q?' }), analysis_id: 'rec-2' }

  it('names the archived conclusion, and carries the id of the new one', async () => {
    post.mockResolvedValueOnce({ analysis: '{"summary":"s"}', analysis_id: 'rec-1' } as never)
    const first = await investigate({ index: 'auth', alert: {} })
    expect(first.analysis_id).toBe('rec-1')

    post.mockResolvedValueOnce(answer as never)
    const next = await investigateFollowup(first, 'q?')
    const fields = post.mock.calls.at(-1)![1] as Record<string, string>
    expect(fields).toMatchObject({ op: 'followup', question: 'q?', analysis_id: 'rec-1' })
    expect(fields.investigation).toBeUndefined()
    expect(next).toMatchObject({ summary: 'yes', analysis_id: 'rec-2', timeline: [] })
  })

  it('posts the conclusion itself when it was not archived', async () => {
    post.mockResolvedValueOnce(answer as never)
    await investigateFollowup({ summary: 's', mask_hints: [['j***n', 'jchen']] } as unknown as InvestigateResponse, 'q?')
    const fields = post.mock.calls.at(-1)![1] as Record<string, string>
    expect(fields.analysis_id).toBeUndefined()
    expect(JSON.parse(fields.investigation).mask_hints).toEqual([['j***n', 'jchen']])
  })
})
