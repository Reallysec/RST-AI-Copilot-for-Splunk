// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { beforeEach, describe, expect, it } from 'vitest'
import { BUILTIN_RULES_EN, baselineActual, baselineRemediation, baselineRuleTitle } from './baselineLabels'
import { setLang } from '@/lib/i18n'

const pack: { rule_id: string; title: string; remediation_template: string }[] = JSON.parse(
  readFileSync(resolve(__dirname, '../../../bin/baseline_rules_cis.json'), 'utf-8'),
)

beforeEach(() => setLang('zh'))

describe('baseline labels', () => {
  it('covers every rule in the bundled pack with its exact Chinese text', () => {
    expect(Object.keys(BUILTIN_RULES_EN).sort()).toEqual(pack.map((r) => r.rule_id).sort())
    for (const r of pack) {
      expect(BUILTIN_RULES_EN[r.rule_id].zhTitle).toBe(r.title)
      expect(BUILTIN_RULES_EN[r.rule_id].zhRemediation).toBe(r.remediation_template)
    }
  })

  it('leaves the Chinese UI alone', () => {
    expect(baselineRuleTitle('CIS-L-2.2.1-telnet', 'Telnet 服务未监听 (23/tcp)')).toBe('Telnet 服务未监听 (23/tcp)')
    expect(baselineActual('无监控数据（未覆盖）')).toBe('无监控数据（未覆盖）')
  })

  it('swaps shipped titles and remediation in English, keeps edited text', () => {
    setLang('en')
    expect(baselineRuleTitle('CIS-L-2.2.1-telnet', 'Telnet 服务未监听 (23/tcp)')).toBe('Telnet service not listening (23/tcp)')
    expect(baselineRuleTitle('CIS-L-2.2.1-telnet', '我们自己的标题')).toBe('我们自己的标题')
    expect(baselineRuleTitle('CUSTOM-1', 'Telnet 服务未监听 (23/tcp)')).toBe('Telnet 服务未监听 (23/tcp)')
    const zh = pack.find((r) => r.rule_id === 'CIS-L-2.2.4-ftp')!.remediation_template
    expect(baselineRemediation('CIS-L-2.2.4-ftp', zh)).toMatch(/^Unless the business needs it/)
    expect(baselineRemediation('CIS-L-2.2.4-ftp', '改过的整改')).toBe('改过的整改')
  })

  it('translates the engine sentences in results.actual', () => {
    setLang('en')
    expect(baselineActual('无监控数据（未覆盖）')).toBe('No monitoring data (not covered)')
    expect(baselineActual('1 行')).toBe('1 row')
    expect(baselineActual('3 行')).toBe('3 rows')
    expect(baselineActual('status=<缺失>')).toBe('status=<missing>')
    expect(baselineActual('eol-catalog 缺 ubuntu:18.04（需运行 eol_sync 同步）')).toBe('eol-catalog has no ubuntu:18.04 (run eol_sync)')
    expect(baselineActual('Ubuntu 18.04 → ubuntu:18.04 EOL=未知')).toBe('Ubuntu 18.04 → ubuntu:18.04 EOL=unknown')
    expect(baselineActual('未知发行版「Plan9」，无 EOL 数据源，转人工')).toBe('Unknown distribution "Plan9": no end-of-life data, needs manual review')
    expect(baselineActual('dest_port=23')).toBe('dest_port=23')
  })
})
