// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'

import { applyIndexScope, indexFromSpl, replayTurnIndex, resolveTurnIndex } from './splIndex'

describe('indexFromSpl', () => {
  it('reads the index the model wrote, including a leading search and _internal', () => {
    expect(indexFromSpl('search index=_internal earliest=-1h | stats count')).toBe('_internal')
    expect(indexFromSpl('index="main" host=ws1')).toBe('main')
    expect(indexFromSpl('index=* earliest=-24h | timechart count')).toBe('*')
    expect(indexFromSpl('| tstats count where index=fw by host')).toBe('fw')
  })

  it('ignores exclusions, quoted lookalikes and indexes inside a subsearch', () => {
    expect(indexFromSpl('index=auth NOT index=web Failed')).toBe('auth')
    expect(indexFromSpl('index!=web index=auth')).toBe('auth')
    expect(indexFromSpl('search "index=fake" index=auth Failed')).toBe('auth')
    expect(indexFromSpl('search index=outer [search index=inner | head 1] user=*')).toBe('outer')
  })

  it('does not treat a grouping parenthesis as part of the index name', () => {
    expect(indexFromSpl('(index=auth)')).toBe('auth')
    expect(indexFromSpl('(index=windows OR index=wineventlog) Failed')).toBe('windows,wineventlog')
    expect(indexFromSpl('search (index=auth) OR (index=web) Failed')).toBe('auth,web')
  })

  it('reads the scope from the search, not from an index field after a pipe', () => {
    expect(indexFromSpl('index=auth | stats count by index | search index=windows')).toBe('auth')
    expect(indexFromSpl('Failed | where index="auth"')).toBeNull()
    expect(indexFromSpl("index=auth user=O'Brien OR index=windows")).toBe('auth,windows')
  })

  it('joins several indexes and lets * mean all of them', () => {
    expect(indexFromSpl('index=auth OR index=windows Failed')).toBe('auth,windows')
    expect(indexFromSpl('index IN (auth, windows) Failed')).toBe('auth,windows')
    expect(indexFromSpl('index=* OR index=auth')).toBe('*')
    expect(indexFromSpl('Failed password')).toBeNull()
  })

  // The extractor used to be /<backspace>index/ in streamingClient.ts, which
  // matches nothing. This is the query the home page actually runs.
  it('matches a real index= clause (a literal backspace does not)', () => {
    const spl = 'search index=auth Failed password'
    expect(indexFromSpl(spl)).toBe('auth')
    // U+0008 is the backspace the old extractor used instead of a word boundary.
    expect(new RegExp(String.fromCharCode(8) + 'index', 'i').exec(spl)).toBeNull()
  })
})

describe('applyIndexScope', () => {
  it('replaces the index the search runs on and keeps the rest of the pipeline', () => {
    expect(applyIndexScope('search index=os Failed | stats count by user', 'auth')).toBe(
      'search index=auth Failed | stats count by user',
    )
    expect(applyIndexScope('index=* sourcetype=auth | top user', 'auth')).toBe(
      'index=auth sourcetype=auth | top user',
    )
    expect(applyIndexScope('| tstats count where index=* by host', 'fw')).toBe(
      '| tstats count where index=fw by host',
    )
  })

  it('collapses an OR of indexes and drops exclusions, without touching a subsearch', () => {
    expect(applyIndexScope('index=os OR index=web Failed | head 5', 'auth')).toBe('index=auth Failed | head 5')
    expect(applyIndexScope('index=os NOT index=web Failed', 'auth')).toBe('index=auth Failed')
    expect(applyIndexScope('index=os [search index=web | fields user] user=*', 'auth')).toBe(
      'index=auth [search index=web | fields user] user=*',
    )
  })

  it('keeps grouping parentheses balanced when the search is pinned to one index', () => {
    expect(applyIndexScope('(index=auth) Failed', 'windows')).toBe('(index=windows) Failed')
    expect(applyIndexScope('(index=windows OR index=wineventlog) Failed', 'auth')).toBe('(index=auth) Failed')
    expect(applyIndexScope('search (index=auth) OR (index=web) Failed', 'windows')).toBe(
      'search (index=windows) Failed',
    )
  })

  it('drops nested groups and a boolean left behind by an exclusion', () => {
    expect(applyIndexScope('((index=auth)) OR ((index=web)) Failed', 'windows')).toBe('((index=windows)) Failed')
    expect(applyIndexScope('NOT ((index=web)) OR ((index=auth)) Failed', 'windows')).toBe('((index=windows)) Failed')
    expect(applyIndexScope('NOT (index=web) OR index=auth Failed', 'windows')).toBe('index=windows Failed')
    expect(applyIndexScope('(index=auth) OR NOT (index=web) Failed', 'windows')).toBe('(index=windows) Failed')
  })

  it('sees a NOT written immediately after a parenthesis, and keeps an OR that still joins another condition', () => {
    expect(applyIndexScope('(NOT (index=web)) OR index=auth Failed', 'windows')).toBe('index=windows Failed')
    expect(applyIndexScope('(NOT index=web)', 'windows')).toBe('index=windows')
    expect(applyIndexScope('index=auth OR index=web OR host=x', 'windows')).toBe('index=windows OR host=x')
    expect(applyIndexScope('NOT index=web OR host=x', 'windows')).toBe('index=windows OR host=x')
    expect(applyIndexScope('index=auth OR (index=web OR host=x)', 'windows')).toBe('index=windows OR ( host=x)')
    expect(applyIndexScope('(NOT index=web OR host=x)', 'windows')).toBe('index=windows ( host=x)')
    expect(applyIndexScope('index=auth OR index=web OR (index=fw host=x)', 'windows')).toBe(
      'index=windows OR (index=windows host=x)',
    )
    expect(applyIndexScope('(index=auth OR index=fw host=x)', 'windows')).toBe(
      '(index=windows OR index=windows host=x)',
    )
  })

  it('does not rewrite empty parentheses that belong to the query', () => {
    const spl = 'index=auth "()" | rex field=user "s/()//" | eval t=now() [search index=web | eval u=now()]'
    expect(applyIndexScope(spl, 'windows')).toBe(
      'index=windows "()" | rex field=user "s/()//" | eval t=now() [search index=web | eval u=now()]',
    )
  })

  it('leaves an index field after the first pipe alone', () => {
    expect(applyIndexScope('index=auth | where index="auth" OR user="x"', 'web')).toBe(
      'index=web | where index="auth" OR user="x"',
    )
    expect(applyIndexScope('index=auth | stats count by index | search index=auth', 'web')).toBe(
      'index=web | stats count by index | search index=auth',
    )
    expect(applyIndexScope('index=auth | eval src=if(index="auth","a","b")', 'web')).toBe(
      'index=web | eval src=if(index="auth","a","b")',
    )
    expect(applyIndexScope('| tstats count where index=auth by host | search index=auth', 'web')).toBe(
      '| tstats count where index=web by host | search index=auth',
    )
    expect(applyIndexScope('Failed | where index="auth"', 'web')).toBe('index=web Failed | where index="auth"')
  })

  it('keeps the spacing inside quoted terms', () => {
    expect(applyIndexScope('index=os OR index=web "Failed  password"', 'auth')).toBe('index=auth "Failed  password"')
  })

  it('does not read a single quote in a search term as the start of a string', () => {
    expect(applyIndexScope("index=auth user=O'Brien OR index=windows", 'web')).toBe("index=web user=O'Brien")
  })

  it('pins an index onto a search that named none, and does not invent a search in front of a generating command', () => {
    expect(applyIndexScope('Failed password', 'auth')).toBe('index=auth Failed password')
    expect(applyIndexScope('search Failed password', 'auth')).toBe('search index=auth Failed password')
    expect(applyIndexScope('| inputlookup users.csv', 'auth')).toBe('| inputlookup users.csv')
  })
})

describe('resolveTurnIndex / replayTurnIndex', () => {
  it('uses the SPL index only when the analyst did not pin one', () => {
    expect(resolveTurnIndex('', 'search index=auth Failed')).toEqual({ index: 'auth', fromSpl: true })
    expect(resolveTurnIndex('windows', 'search index=auth Failed')).toEqual({ index: 'windows', fromSpl: false })
    expect(resolveTurnIndex('', 'Failed password')).toEqual({ index: null, fromSpl: false })
  })

  it('replays a stored turn on the index in its SPL', () => {
    expect(replayTurnIndex('search index=auth Failed', 'windows')).toBe('auth')
    expect(replayTurnIndex('Failed password', 'windows')).toBe('windows')
  })
})

describe('streaming client', () => {
  it('asks resolveTurnIndex for the index instead of a backspace regex', () => {
    const src = readFileSync(new URL('./streamingClient.ts', import.meta.url), 'utf8')
    expect(src).toContain('resolveTurnIndex')
    expect(src).not.toContain('\x08index')
  })
})
