// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { describe, expect, it } from 'vitest'

import { setLang } from '@/lib/i18n'
import { apiErrorMessage } from '@/locales/errors'

const body = {
  detail: '告警不存在或已过期',
  code: 'alert_not_found',
  params: { id: 'x' },
}

describe('apiErrorMessage', () => {
  it('中文界面直接用后端的 detail —— 那是唯一真源', () => {
    setLang('zh')
    expect(apiErrorMessage(body)).toBe('告警不存在或已过期')
  })

  it('英文界面按码取模板并填参数', () => {
    setLang('en')
    expect(apiErrorMessage(body)).toBe('The alert does not exist or has expired.')
  })

  it('没带码的老错误退回 detail，不能变成空白', () => {
    setLang('en')
    expect(apiErrorMessage({ detail: '某个第三方中间件的话' })).toBe('某个第三方中间件的话')
  })

  it('码没有英文文案时同样退回 detail', () => {
    setLang('en')
    expect(apiErrorMessage({ detail: '中文原文', code: 'not_a_real_code' })).toBe('中文原文')
  })

  it('缺参数时占位符原样留着，不渲染成 undefined', () => {
    setLang('en')
    expect(apiErrorMessage({ code: 'rate_limited', params: {} })).toContain('{seconds}')
  })

  it('完全不是对象的响应体走 fallback', () => {
    setLang('en')
    expect(apiErrorMessage(null, 'HTTP 502')).toBe('HTTP 502')
  })

  it('外层 {reason} 里包着带码的库错误：先翻内层再填外层', () => {
    setLang('en')
    const wrapped = {
      detail: '通道发送失败：开始时间晚于结束时间。',
      code: 'channel_error',
      params: { reason: '开始时间晚于结束时间。', reason_code: 'start_after_end', reason_params: {} },
    }
    expect(apiErrorMessage(wrapped)).toBe('Sending through the channel failed: The start time is after the end time.')
  })

  it('feature_id 把中文功能名换成英文名', () => {
    setLang('en')
    const sealed = { detail: 'x', code: 'feature_sealed', params: { feature: '告警批量研判', feature_id: 'alert_triage' } }
    expect(apiErrorMessage(sealed)).not.toContain('告警')
  })

  it('a truncated model reply says what to do, in the UI language', () => {
    const cut = (advice: string, finish = 'length') => ({
      detail: '模型调用失败：LLM output truncated at max_tokens=4096 (finish_reason=' + finish + '); ' + advice,
      code: 'llm_error',
      params: { reason: 'LLM output truncated at max_tokens=4096 (finish_reason=' + finish + '); ' + advice },
    })
    const off = cut('set Thinking mode to Off in AI settings, or use a non-reasoning model')
    const stuck = cut("this model's thinking cannot be switched off: use a non-reasoning model, or send less at once")
    setLang('zh')
    expect(apiErrorMessage(off)).toContain('思考模式')
    // An empty answer counts as truncated whatever finish_reason the gateway sends.
    expect(apiErrorMessage(cut('set Thinking mode to Off in AI settings', 'stop'))).toContain('思考模式')
    expect(apiErrorMessage(stuck)).toContain('关不掉')
    expect(apiErrorMessage(stuck)).not.toContain('LLM output')
    setLang('en')
    expect(apiErrorMessage(off)).toContain('Thinking mode to Off')
    expect(apiErrorMessage(stuck)).toContain('cannot be switched off')
    expect(apiErrorMessage(stuck)).not.toContain('Thinking mode to Off')
  })
})
