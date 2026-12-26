// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import type { Bundle } from '@/lib/i18n'
import { interpolate } from '@/lib/i18n'

import { alertsCopy } from './alerts'
import { dialogsCopy } from './dialogs'
import { postureCopy } from './posture'
import { triageCopy } from './triage'

/** `<key>One` is the English singular of `<key>` (n === 1); zh has no plural, so its copy is the same. */
const bundles = Object.entries(
  import.meta.glob<Record<string, unknown>>('./*.ts', { eager: true }),
).flatMap(([file, mod]) =>
  Object.entries(mod)
    .filter(([, v]) => typeof v === 'object' && v !== null && 'zh' in v && 'en' in v)
    .map(([name, v]) => [`${file}:${name}`, v as Bundle] as const),
)

describe('singular copy', () => {
  it('every <key>One pairs with <key>, keeps zh, and reads singular in en', () => {
    let seen = 0
    for (const [where, b] of bundles) {
      for (const key of Object.keys(b.zh).filter((k) => k.endsWith('One'))) {
        const base = key.slice(0, -3)
        if (!(base in b.zh)) continue // a key that merely ends in "One"
        seen++
        const en = b.en[key]
        expect(en, `${where} ${key}`).toBeTruthy()
        expect(interpolate(b.zh[key], { n: 1 }), `${where} ${key}`).toBe(interpolate(b.zh[base], { n: 1 }))
        expect(interpolate(en ?? '', { n: 1 }), `${where} ${key}`).not.toBe(interpolate(b.en[base] ?? '', { n: 1 }))
      }
    }
    expect(seen).toBeGreaterThan(50)
  })

  it('backlog #4 / #15 strings', () => {
    expect(interpolate(triageCopy.en.writeBackEsOkOne, { n: 1 })).toBe('Wrote the disposition of 1 notable back to ES')
    expect(interpolate(triageCopy.en.writeBackEsOk, { n: 2 })).toBe('Wrote the disposition of 2 notables back to ES')
    expect(interpolate(postureCopy.en.noisyMetaOne, { n: 1 })).toBe('1 alert')
    expect(interpolate(postureCopy.zh.noisyMetaOne, { n: 1 })).toBe('1 条')
  })

  it('a line with two counts takes a noun per count', () => {
    const run = (n: number, k: number, lang: 'zh' | 'en') =>
      interpolate(alertsCopy[lang].autoTriageRun, {
        rule: 'R', n, k,
        alerts: alertsCopy[lang][n === 1 ? 'nounAlert' : 'nounAlerts'],
        clusters: alertsCopy[lang][k === 1 ? 'nounCluster' : 'nounClusters'],
      })
    expect(run(1, 1, 'en')).toBe('R: 1 alert → 1 cluster')
    expect(run(3, 1, 'en')).toBe('R: 3 alerts → 1 cluster')
    expect(run(3, 2, 'zh')).toBe('R：3 条告警 → 2 簇')
  })

  it('a one-step trace header', () => {
    expect(interpolate(dialogsCopy.en.invTraceFailedOne, { n: 1, f: 1 })).toBe('1 step, failed')
    expect(interpolate(dialogsCopy.en.invTraceRefusedOne, { n: 1, r: 1 })).toBe('1 step, refused')
  })
})
