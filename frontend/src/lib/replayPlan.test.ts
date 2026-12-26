// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { replayPlan } from './history'

describe('replayPlan', () => {
  it('asks a question with no index on the default "auto" index (was dropped)', () => {
    expect(replayPlan({ question: 'who failed to log in' }, '')).toEqual({ kind: 'ask', index: '' })
  })

  it('uses the pinned default index when the payload has none', () => {
    expect(replayPlan({ question: 'q' }, ' main ')).toEqual({ kind: 'ask', index: 'main' })
  })

  it('the payload index wins over the default', () => {
    expect(replayPlan({ question: 'q', index: 'auth' }, 'main')).toEqual({ kind: 'ask', index: 'auth' })
  })

  it('executes a cached DSL against a known index', () => {
    const dsl = { search: 'index=auth | stats count' }
    expect(replayPlan({ question: 'q', index: 'auth', dsl }, '')).toEqual({ kind: 'execute', index: 'auth', dsl })
  })

  it('asks again when a cached DSL has no index to run on', () => {
    expect(replayPlan({ question: 'q', dsl: { search: 'x' } }, '')).toEqual({ kind: 'ask', index: '' })
  })

  it('executes a cached SPL against the index written in it when none was stored', () => {
    const dsl = { spl: 'search index=auth Failed | head 5' }
    expect(replayPlan({ question: 'q', index: '', dsl }, '')).toEqual({ kind: 'execute', index: 'auth', dsl })
  })

  it('runs a cached SPL on the index it names, not a different pin stored beside it', () => {
    const dsl = { spl: 'search index=auth Failed' }
    expect(replayPlan({ question: 'q', index: 'windows', dsl }, 'main')).toEqual({
      kind: 'execute',
      index: 'auth',
      dsl,
    })
  })

  it('nothing to replay without a question', () => {
    expect(replayPlan(null, 'main')).toBeNull()
    expect(replayPlan({ question: '' }, 'main')).toBeNull()
  })
})
