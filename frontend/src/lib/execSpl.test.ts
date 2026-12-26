// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { baseSearch, buildExecDsl, isStatsSpl, joinPipeline, pipelineTail, splitPipeline } from './execSpl'

describe('splitPipeline', () => {
  it('splits on top-level pipes only', () => {
    expect(splitPipeline('index=os "a | b" | stats count by [search x | y]')).toEqual([
      'index=os "a | b"',
      'stats count by [search x | y]',
    ])
  })
  it('keeps a generating command as an empty head', () => {
    expect(splitPipeline('| tstats count where index=* by index')).toEqual(['', 'tstats count where index=* by index'])
    expect(baseSearch('| tstats count')).toBe('')
  })
  it('drops a leading search keyword from the base', () => {
    expect(baseSearch('search index=os Failed | head 5')).toBe('index=os Failed')
    expect(pipelineTail('index=os | rex "x" | head 5')).toEqual(['rex "x"', 'head 5'])
    expect(joinPipeline('index=os', ['head 5'])).toBe('index=os | head 5')
  })
})

describe('buildExecDsl', () => {
  it('caps an event search with head and respects an existing head', () => {
    expect(buildExecDsl({ spl: 'index=os Failed' }, 50, null)).toEqual({ spl: 'index=os Failed | head 50' })
    expect(buildExecDsl({ spl: 'index=os | head 5' }, 50, null)).toEqual({ spl: 'index=os | head 5' })
  })
  it('never caps a stats table, and sorts server-side without a cap', () => {
    expect(isStatsSpl('index=os | stats count by src')).toBe(true)
    expect(buildExecDsl({ spl: 'index=os | stats count by src' }, 50, { col: 'count', dir: 'desc' })).toEqual({
      spl: 'index=os | stats count by src | sort 0 -count',
    })
  })
})
