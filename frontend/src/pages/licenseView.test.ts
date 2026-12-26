// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { featureChips, featuresView, statusNotice } from '@/pages/licenseView'
import { errorEn } from '@/locales/errors'
import { licenseCopy } from '@/locales/license'

// 只看选了哪条文案：键 + 变量原样回显。
const t = ((k: string, v?: Record<string, unknown>) => (v ? `${k}:${JSON.stringify(v)}` : k)) as never

describe('statusNotice', () => {
  it('warns about the node limit during the first-contact window', () => {
    for (const s of ['valid', 'expiring', 'grace']) {
      expect(statusNotice(t, s, null, 3)).toEqual({
        title: 'noticeNodeLimitTitle',
        desc: 'noticeNodeLimitGraceDesc:{"n":3}',
        allowReactivate: false,
      })
    }
  })

  it('stays quiet for activated hosts without a node limit', () => {
    expect(statusNotice(t, 'grace', null, null)).toBeNull()
    expect(statusNotice(t, 'valid')).toBeNull()
  })

  it('keeps the heartbeat_lost node-limit copy', () => {
    expect(statusNotice(t, 'heartbeat_lost', null, 2)?.desc).toBe('noticeNodeLimitDesc:{"n":2}')
    expect(statusNotice(t, 'heartbeat_lost', null, null)?.title).toBe('noticeHeartbeatTitle')
  })

  it('keeps the host mismatch notice', () => {
    expect(statusNotice(t, 'invalid', 'license_host_mismatch')?.title).toBe('noticeHostMismatchTitle')
    expect(statusNotice(t, 'unactivated', null, 3)).toBeNull()
  })
})

describe('featureChips', () => {
  it('merges ids that share a display name', () => {
    const chips = featureChips(['detection', 'detection_rule_copilot', 'reports'])
    expect(chips).toHaveLength(2)
    expect(chips[0].ids).toEqual(['detection', 'detection_rule_copilot'])
  })

  it('names the legacy solutions_library id instead of showing it raw', () => {
    expect(featureChips(['solutions_library'])[0].label).not.toBe('solutions_library')
  })

  it('marks sealed features locked on this host', () => {
    const chips = featureChips(['detection', 'detection_rule_copilot', 'reports'], ['detection_rule_copilot'])
    expect(chips.map((c) => !!c.locked)).toEqual([true, false])
  })

  it('lists locked features next to the wildcard instead of hiding them in "all"', () => {
    const chips = featureChips(['*'], ['alert_triage'])
    expect(chips).toHaveLength(2)
    expect(chips[0]).toEqual({ label: '*', ids: ['*'] })
    expect(chips[1]).toMatchObject({ ids: ['alert_triage'], locked: true })
  })

  it('shows locked features with their lock label for a legacy payload (features=None -> ["*"])', () => {
    const chips = featureChips(['*'], ['alert_triage', 'detection_rule_copilot'])
    expect(chips).toHaveLength(3)
    expect(chips[0]).toEqual({ label: '*', ids: ['*'] })
    expect(chips.slice(1).every((c) => c.locked)).toBe(true)
  })

  it('counts nothing unlocked for an explicit empty features list', () => {
    const chips = featureChips([], ['alert_triage', 'detection_rule_copilot'])
    expect(chips.filter((c) => !c.locked)).toHaveLength(0)
    expect(chips).toHaveLength(0)
  })

  it('unlocked count = granted engines minus sealed_locked', () => {
    const chips = featureChips(['alert_triage', 'reports', 'detection'], ['alert_triage'])
    expect(chips.filter((c) => !c.locked)).toHaveLength(2)
  })

  it('drops locked ids the license does not grant (fail-closed probe lists every sealed engine)', () => {
    const chips = featureChips(['alert_triage', 'reports'], ['alert_triage', 'platform_ops_copilot'])
    expect(chips.map((c) => [c.ids, !!c.locked])).toEqual([[['alert_triage'], true], [['reports'], false]])
  })

  it('keeps wildcard and unknown ids', () => {
    expect(featureChips(['*', 'mystery'])).toEqual([
      { label: '*', ids: ['*'] },
      { label: 'mystery', ids: ['mystery'] },
    ])
  })
})

describe('sealed-locked hint copy', () => {
  it('has an offline variant that does not talk about nodes', () => {
    for (const lang of ['zh', 'en'] as const) {
      const off = licenseCopy[lang].sealedLockedHintOffline
      expect(off).toBeTruthy()
      expect(off).not.toMatch(/node|节点/i)
    }
  })
})

describe('node-limit English copy', () => {
  it('reads correctly for a one-node license (no "all 1 nodes")', () => {
    const texts = [licenseCopy.en.noticeNodeLimitDesc, licenseCopy.en.noticeNodeLimitGraceDesc,
      errorEn.license_node_limit_reached]
    for (const s of texts) {
      expect(s).not.toMatch(/all \{(n|max_nodes)\} nodes/)
      expect(s).toMatch(/node limit \(\{(n|max_nodes)\}\)/)
    }
  })
})

describe('featuresView', () => {
  const base = { features: ['*'], sealed_locked: [] as string[], activation_mode: 'online' as const }

  it('no locked engines: no hint, wildcard label', () => {
    const v = featuresView(base)
    expect([v.lockedN, v.hintKey, v.descKey, v.wildcardTitleKey]).toEqual([0, null, 'featuresWildcardLabel', 'featureWildcardTitle'])
  })

  it('legacy features=None is not called a wildcard', () => {
    const v = featuresView({ ...base, features_legacy: true })
    expect([v.descKey, v.wildcardTitleKey]).toEqual(['featuresLegacyLabel', 'featureLegacyTitle'])
  })

  it('per-id license counts only unlocked chips', () => {
    const v = featuresView({ ...base, features: ['alert_triage', 'reports', 'detection'], sealed_locked: ['alert_triage'] })
    expect([v.wildcard, v.lockedN, v.unlockedN, v.descKey]).toEqual([false, 1, 2, 'featuresLockedHere'])
  })

  it('does not count locked ids the license does not grant', () => {
    const v = featuresView({ ...base, features: ['reports'], sealed_locked: ['alert_triage', 'platform_ops_copilot'] })
    expect([v.lockedN, v.unlockedN, v.hintKey]).toEqual([0, 1, null])
  })

  it('picks the hint by cause: crashed check > offline > online', () => {
    const locked = { ...base, sealed_locked: ['alert_triage'] }
    expect(featuresView(locked).hintKey).toBe('sealedLockedHint')
    expect(featuresView({ ...locked, activation_mode: 'offline' }).hintKey).toBe('sealedLockedHintOffline')
    expect(featuresView({ ...locked, activation_mode: 'offline', sealed_check_failed: true }).hintKey).toBe('sealedLockedHintUnknown')
    expect(featuresView({ ...locked, sealed_check_failed: true }).hintKey).toBe('sealedLockedHintUnknown')
    // no fingerprint: its own hint, never the generic 'refresh later' one
    expect(featuresView({ ...locked, activation_mode: 'offline', sealed_check_failed: true, sealed_check_reason: 'no_fingerprint' }).hintKey).toBe('sealedLockedHintNoFingerprint')
    expect(featuresView({ ...locked, sealed_check_failed: true, sealed_check_reason: 'other' }).hintKey).toBe('sealedLockedHintUnknown')
  })

  it('crash hint copy does not guess a cause', () => {
    for (const lang of ['zh', 'en'] as const) {
      expect(licenseCopy[lang].sealedLockedHintUnknown).not.toMatch(/node|节点|offline|离线|vendor|供应商/i)
    }
  })
})
