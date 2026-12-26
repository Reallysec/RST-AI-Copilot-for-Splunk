// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { applyWindow } from './chat'

describe('applyWindow', () => {
  it('leaves the SPL alone with no range picked', () => {
    expect(applyWindow('index=os earliest=-1h', undefined, undefined)).toEqual({ spl: 'index=os earliest=-1h', window: null })
  })
  // The picker is the only time source once it is set: the model's own
  // earliest= goes, and the chip says it was replaced.
  it('replaces an in-SPL window and says so', () => {
    const r = applyWindow('index=os earliest=-1h latest=now Failed | stats count', '2026-09-01T00:00:00Z', undefined)
    expect(r.spl).toBe('index=os Failed | stats count')
    expect(r.window?.mode).toBe('replaced')
  })
  it('reports added when the SPL had none', () => {
    expect(applyWindow('index=os Failed', '2026-09-01T00:00:00Z', '2026-09-02T00:00:00Z').window?.mode).toBe('added')
  })
})
