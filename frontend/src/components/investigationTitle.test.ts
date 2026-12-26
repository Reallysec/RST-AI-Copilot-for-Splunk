// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { setLang } from '@/lib/i18n'
import { alertTitle, degradedBody, traceHeader } from './investigationTitle'

/* 兜底那句现在跟着界面语言走，所以断言之前先把语言钉死 —— 不钉的话它取的是
   `navigator.language`，在 node 环境里是 en。 */
beforeEach(() => setLang('zh'))
afterEach(() => setLang('zh'))

describe('alertTitle', () => {
  it('模型给了类型就用它', () => {
    expect(alertTitle('暴力破解', null)).toBe('暴力破解')
  })

  it('后端把缺失兜成 "unknown" —— 那不是标题，退回规则名', () => {
    expect(alertTitle('unknown', { rule: { name: '敏感文件访问' } })).toBe('敏感文件访问')
    expect(alertTitle('', { search_name: '权限提升' })).toBe('权限提升')
  })

  it('_source 包一层也认', () => {
    expect(alertTitle(undefined, { _source: { rule_name: '异常外联' } })).toBe('异常外联')
  })

  it('什么都没有时给一句兜底，不是 unknown', () => {
    expect(alertTitle('unknown', {})).toBe('告警调查')
    expect(alertTitle(null, null)).toBe('告警调查')

    setLang('en')
    expect(alertTitle('unknown', {})).toBe('Alert investigation')
  })
})

import { esComment } from './investigationTitle'

describe('esComment', () => {
  it('summary + top 3 actions, capped', () => {
    const c = esComment('Copilot', { summary: 'brute force', recommended_actions: ['a', 'b', 'c', 'd'] } as never)
    expect(c).toBe('[Copilot] brute force\n- a\n- b\n- c')
  })
})

describe('traceHeader', () => {
  const ok = { error: null }
  const failed = { error: 'search_failed' }
  const refused = { error: 'not_read_only:delete', refused: true }

  it('守卫拒绝单独计数，不算失败', () => {
    expect(traceHeader([ok, refused])).toBe('2 步，1 步被拒绝')
    expect(traceHeader([ok, failed])).toBe('2 步，1 步失败')
    expect(traceHeader([failed, refused, ok])).toBe('3 步，1 步失败，1 步被拒绝')
    expect(traceHeader([ok])).toBe('1 步，全部成功')
  })

  it('en', () => {
    setLang('en')
    expect(traceHeader([failed, refused])).toBe('2 steps, 1 failed, 1 refused')
    expect(traceHeader([ok, ok], 25)).toBe('2 steps, all succeeded (showing the first 2 of 25)')
  })

  it('超过显示上限时跟「N 轮」对上', () => {
    expect(traceHeader([ok, refused], 25)).toBe('2 步，1 步被拒绝（共 25 步，仅显示前 2 步）')
    expect(traceHeader([ok, refused], 2)).toBe('2 步，1 步被拒绝')
    expect(traceHeader([ok])).toBe('1 步，全部成功')
  })
})

describe('degradedBody', () => {
  it('回退分析写明复用了几次检索；0 次就说只分析了告警', () => {
    expect(degradedBody({ fallback_searches: 2 })).toBe('自主调查未完成，以下结论由简化分析生成（复用了 2 次检索结果）。')
    expect(degradedBody({ fallback_searches: 0 })).toBe('自主调查未完成，以下结论由简化分析生成（仅分析了告警本身）。')
    expect(degradedBody({})).toContain('无法解析')
  })

  it('en', () => {
    setLang('en')
    expect(degradedBody({ fallback_searches: 3 })).toBe(
      'Agentic investigation did not finish; this result comes from a simplified analysis (reusing 3 search(es)).',
    )
  })
})
