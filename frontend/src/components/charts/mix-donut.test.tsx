// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'

import { MixDonut } from './mix-donut'

describe('MixDonut', () => {
  it('does not redefine a theme colour as itself (info slice would turn black)', () => {
    const html = renderToStaticMarkup(
      <MixDonut
        title="Severity"
        centerLabel="Alerts"
        slices={[
          { key: 'info', name: 'Info', count: 3, color: 'var(--color-info)' },
          { key: 'high', name: 'High', count: 1, color: 'var(--color-destructive)' },
        ]}
      />,
    )
    expect(html).not.toMatch(/--color-info:/)
    expect(html).toContain('background-color:var(--color-info)')
  })
})
