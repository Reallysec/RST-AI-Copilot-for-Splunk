// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { emitUpgradeNeeded, isPaidFeature } from '@/lib/api'

describe('emitUpgradeNeeded', () => {
  it('fires only for feature_sealed', () => {
    expect(emitUpgradeNeeded('feature_sealed', { feature: '事件报告', feature_id: 'incident_report' })).toBe(true)
    // 许可含功能但引擎解不开、权限不够、许可失效 —— 都不是升级能解决的，不弹。
    expect(emitUpgradeNeeded('engine_locked', { feature: '告警批量研判' })).toBe(false)
    expect(emitUpgradeNeeded('forbidden', { capability: 'copilot_admin' })).toBe(false)
    expect(emitUpgradeNeeded('license_invalid', undefined)).toBe(false)
  })
})

describe('isPaidFeature', () => {
  it('knows the gate ids and nothing else', () => {
    expect(isPaidFeature('scheduled_reports')).toBe(true)
    expect(isPaidFeature('agentic_investigation')).toBe(true)
    // 2026-12 起归开源版：旧许可里还有这些 id，但已不是收费功能。
    expect(isPaidFeature('reports')).toBe(false)
    expect(isPaidFeature('alert_triage')).toBe(false)
    expect(isPaidFeature('solutions_library')).toBe(false)
  })
})
