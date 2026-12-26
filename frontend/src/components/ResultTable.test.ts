// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'

import { CellValue } from './ResultTable'

/*
 * rc7: a long Process_Command_Line ran over the Account_Name / EventCode
 * columns. A cell's content must stay inside the cell: one truncated line
 * with the full value in the title.
 */
const CMD = 'powershell.exe -nop -w hidden -enc ' + 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA'.repeat(4)

describe('ResultTable cells', () => {
  it('a long value is a full-width, truncated preview with the whole value as title', () => {
    const html = renderToStaticMarkup(createElement(CellValue, { value: CMD }))
    expect(html).toMatch(/^<button[^>]*class="[^"]*\bw-full\b[^"]*\btruncate\b/)
    expect(html).toContain(`title="${CMD}"`)
  })

  it('a short value is a block, truncated line with its title', () => {
    const html = renderToStaticMarkup(
      createElement(CellValue, { value: String.raw`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` }),
    )
    expect(html).toMatch(/^<span[^>]*class="[^"]*\bblock\b[^"]*\btruncate\b/)
    expect(html).toContain('title="C:\\Windows\\System32')
  })
})
