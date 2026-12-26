// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { stripOrdinal } from './ordinal'

describe('stripOrdinal', () => {
  it('drops a model-written ordinal the UI already numbers', () => {
    expect(stripOrdinal('1. Verify with DC admin whether DC01 …')).toBe('Verify with DC admin whether DC01 …')
    expect(stripOrdinal('12) Reset passwords')).toBe('Reset passwords')
    expect(stripOrdinal('2、封禁源 IP')).toBe('封禁源 IP')
    expect(stripOrdinal('3．隔离主机')).toBe('隔离主机')
    expect(stripOrdinal('（4）重置密码')).toBe('重置密码')
    expect(stripOrdinal('(5) Notify the owner')).toBe('Notify the owner')
    expect(stripOrdinal('第6步、检查日志')).toBe('检查日志')
    expect(stripOrdinal('第7条 复核白名单')).toBe('复核白名单')
    expect(stripOrdinal('第8项：更新签名')).toBe('更新签名')
    expect(stripOrdinal('  1.Verify')).toBe('Verify')
  })

  it('keeps numbers that are not ordinals', () => {
    for (const s of ['4625 failed logons from 10.10.20.57', '10.10.20.57 is a jump server', '3.5 GB left the host',
      '2026-10-12 spike', '100. is not an ordinal here', 'Check `index=* | head 5`',
      '第3条规则命中后复核', '1.x versions are EOL', '1.x版本已停止维护', '１．全角序号不认（与报告一致）']) {
      expect(stripOrdinal(s)).toBe(s)
    }
  })

  it('leaves a bare ordinal and non-strings alone', () => {
    expect(stripOrdinal('1.')).toBe('1.')
    expect(stripOrdinal(undefined)).toBe(undefined)
    expect(stripOrdinal(3)).toBe(3)
  })
})
