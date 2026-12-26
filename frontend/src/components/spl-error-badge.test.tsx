// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { renderToStaticMarkup } from 'react-dom/server'
import { afterEach, describe, expect, it } from 'vitest'

import { setLang } from '@/lib/i18n'
import { SplErrorBadge } from './spl-error-badge'

const items = [{ spl: '| lookup asset_list ip as src_ip where category=scanner', error: "Error in 'lookup' command" }]

describe('SplErrorBadge', () => {
  afterEach(() => setLang('zh'))

  it('marks rejected advice SPL in Chinese with the parser message as tooltip', () => {
    setLang('zh')
    const html = renderToStaticMarkup(<SplErrorBadge items={items} />)
    expect(html).toContain('语法错误')
    expect(html).toContain('title="Splunk 解析不了这段 SPL：| lookup asset_list')
    expect(html).toContain('Error in &#x27;lookup&#x27; command')
  })

  it('gives screen readers the detail once: tooltip badge hidden, sr-only copy read', () => {
    setLang('en')
    const html = renderToStaticMarkup(<SplErrorBadge items={items} />)
    expect(html).toMatch(/<span[^>]*title="[^"]*"[^>]*aria-hidden="true"|aria-hidden="true"[^>]*title=/)
    expect(html).toContain('<span class="sr-only">Syntax error: Splunk can’t parse this SPL: | lookup asset_list')
  })

  it('marks it in English', () => {
    setLang('en')
    const html = renderToStaticMarkup(<SplErrorBadge items={items} />)
    expect(html).toContain('Syntax error')
    expect(html).toContain('Splunk can’t parse this SPL: | lookup asset_list')
  })

  const indexItems = [
    { spl: 'index=dns query=evil.com', kind: 'index_missing', index: 'dns' },
    { spl: 'index=main host=ws1', kind: 'index_empty', index: 'main' },
    { spl: '| lookup asset_list ip', kind: 'syntax', error: 'Error in lookup' },
  ]

  it('marks unknown and empty indexes apart from syntax errors (zh)', () => {
    setLang('zh')
    const html = renderToStaticMarkup(<SplErrorBadge items={indexItems} />)
    expect(html).toContain('语法错误')
    expect(html).toContain('title="你能看到的索引里没有 dns：index=dns query=evil.com"')
    expect(html).toContain('>无此索引或无权限<')
    expect(html).toContain('title="索引 main 里没有事件：index=main host=ws1"')
    expect(html).toContain('>索引无数据<')
  })

  it('marks unknown and empty indexes in English', () => {
    setLang('en')
    const html = renderToStaticMarkup(<SplErrorBadge items={indexItems} />)
    expect(html).toContain('>Index not found or not permitted<')
    expect(html).toContain('No index named dns among the indexes you can see: index=dns query=evil.com')
    expect(html).toContain('>Index has no data<')
    expect(html).toContain('Index main has no events: index=main host=ws1')
    expect(html).toContain('<span class="sr-only">Index not found or not permitted: No index named dns')
  })

  it('reads archived marks without a kind as syntax errors', () => {
    setLang('en')
    const html = renderToStaticMarkup(<SplErrorBadge items={items} />)
    expect(html).toContain('Syntax error')
    expect(html).not.toContain('Index')
  })

  it('renders nothing for clean, missing or malformed checks', () => {
    for (const v of [undefined, [], 'x', [{ spl: 1 }], [{ spl: 'x', kind: 'index_missing' }], [{ spl: 'x', kind: 'nope', index: 'a' }]]) {
      expect(renderToStaticMarkup(<SplErrorBadge items={v} />)).toBe('')
    }
  })
})
