// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { keyFieldText } from './explain'

describe('keyFieldText', () => {
  it('reads the prompt shape {name, value, why} (archived records showed blank names)', () => {
    expect(keyFieldText({ name: 'src_ip', value: '10.0.0.5', why: 'attacker host' }))
      .toEqual({ name: 'src_ip', value: '10.0.0.5', why: 'attacker host' })
  })

  it('still reads the older {field, meaning} spelling', () => {
    expect(keyFieldText({ field: 'user', value: 'root', meaning: 'privileged' }))
      .toEqual({ name: 'user', value: 'root', why: 'privileged' })
  })

  it('stringifies non-string values and blanks missing ones', () => {
    expect(keyFieldText({ name: 'count', value: 42 })).toEqual({ name: 'count', value: '42', why: '' })
    expect(keyFieldText({})).toEqual({ name: '', value: '', why: '' })
  })
})
