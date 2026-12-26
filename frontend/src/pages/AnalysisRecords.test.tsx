// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'

import { ExplainContent } from './AnalysisRecords'

describe('ExplainContent indicators', () => {
  it('long unbroken indicator chips wrap inside the sheet', () => {
    const long = String.raw`C:\Users\j.chen\AppData\Local\Temp\ls.dmp ` + 'a'.repeat(64)
    const html = renderToStaticMarkup(<ExplainContent payload={{ indicators: [long] }} />)
    const chip = /<span[^>]*class="([^"]*)"[^>]*>C:/.exec(html)?.[1] ?? ''
    expect(chip).toContain('[overflow-wrap:anywhere]')
    expect(chip).toContain('whitespace-normal')
    expect(chip).toContain('max-w-full')
    expect(chip).not.toContain('whitespace-nowrap')
  })
})

describe('EsStateBadges', () => {
  it('lists each ES status with counts and says how many ES did not return', async () => {
    const { EsStateBadges } = await import('@/components/triage/ClusterQueue')
    // No ES ids here, so the labels are shown as ES gave them in either UI language.
    const part = (status_label: string, end: boolean, n: number, disposition_label = '') =>
      ({ label: [status_label, disposition_label].filter(Boolean).join(' · '), end, n, status: '', status_label, disposition: '', disposition_label })
    const html = renderToStaticMarkup(<EsStateBadges state={{ parts: [
      part('New', false, 2), part('Closed', true, 1, 'False Positive'),
    ], missing: 1 }} />)
    expect(html).toContain('New ×2')
    expect(html).toContain('Closed · False Positive<')
    expect(html).toMatch(/1 (without an ES state|条没读到 ES 状态)/)
    const compact = renderToStaticMarkup(<EsStateBadges compact state={{ parts: [
      part('New', false, 2), part('Closed', true, 1),
    ], missing: 0 }} />)
    expect(compact).toContain('+1')
    expect(compact).not.toContain('Closed')
  })
})
