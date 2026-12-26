// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it, vi } from 'vitest'

vi.mock('./core', () => ({
  getJson: vi.fn(),
  getLocale: () => 'en',
  parseJson: (s: unknown) => (typeof s === 'string' ? JSON.parse(s) : s),
  postForm: vi.fn(async () => null),
  readEntry: () => ({
    runs: JSON.stringify([{
      ts: 1791727200, search_name: 'WP', total_alerts: 3, total_clusters: 2,
      clusters: [
        { cluster_id: 'a', severity: 'high', priority_rank: 1, rated: true },
        { cluster_id: 'b', severity: 'info', priority_rank: 999, rated: false },
        { cluster_id: 'c', severity: 'low', priority_rank: 2 },
      ],
    }]),
  }),
}))

describe('autoTriageRun', () => {
  it('counts only clusters the model rated as scored; archives without the flag stay rated', async () => {
    const { autoTriageRun } = await import('./triage')
    const run = await autoTriageRun('1791727200')
    expect(run?.result.clusters.map((c) => c.rated)).toEqual([true, false, true])
    // unrated: no placeholder rank / intent survives normalization
    expect(run?.result.clusters.map((c) => c.priority_rank)).toEqual([1, null, 2])
    expect(run?.result.scored_clusters).toBe(2)
  })
})
