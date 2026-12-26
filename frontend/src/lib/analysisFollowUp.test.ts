// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { beforeEach, describe, expect, it } from 'vitest'
import { alertTypeLabel, clippedTitle, followUpQuestion, recordTitle, tacticLabel } from './analysisFollowUp'
import { setLang } from '@/lib/i18n'

/* 这些断言比的是中文文案，所以先把语言钉死 —— 不钉的话它按 `navigator.language`
   回落，node 环境里是 en。 */
beforeEach(() => setLang('zh'))


describe('followUpQuestion', () => {
  it('调查记录：拿受影响资产接出一句问题', () => {
    expect(
      followUpQuestion({ kind: 'investigation', subject: { type: 'host', value: 'host-2' } }),
    ).toBe('最近 24 小时与 host-2 有关的日志')
  })

  it('结果解读记录：主体就是当初那句问题，原样接回去', () => {
    expect(
      followUpQuestion({ kind: 'explain', subject: { type: 'query', value: '谁在暴力破解' } }),
    ).toBe('谁在暴力破解')
  })

  it('分诊记录接不出问题 —— 主体是「9 clusters」，不是一个能查的东西', () => {
    expect(
      followUpQuestion({ kind: 'triage', subject: { type: 'triage', value: '9 clusters' } }),
    ).toBeNull()
  })

  it('主体缺失或空白时不给按钮', () => {
    expect(followUpQuestion({ kind: 'investigation' })).toBeNull()
    expect(followUpQuestion({ kind: 'investigation', subject: { type: 'host', value: '  ' } })).toBeNull()
  })
})

describe('recordTitle', () => {
  it('有标题就用标题', () => {
    expect(recordTitle({ kind: 'investigation', title: '暴力破解' })).toBe('暴力破解')
  })

  it('后端写的 "unknown" 不是标题 —— 退回主体', () => {
    expect(
      recordTitle({ kind: 'investigation', title: 'unknown', subject: { type: 'host', value: 'host-2' } }),
    ).toBe('host-2')
  })

  it('分诊记录的主体不拿来当标题；取不到数量时按类型兜', () => {
    expect(
      recordTitle({ kind: 'triage', title: 'unknown', subject: { type: 'triage', value: 'some clusters' } }),
    ).toBe('告警分诊')
  })

  it('什么都没有时按类型说一句中文', () => {
    expect(recordTitle({ kind: 'investigation', title: 'unknown' })).toBe('告警调查')
  })

  it('分诊标题按当前语言从数量重拼（旧记录里写死的中文标题也一样）', () => {
    const rec = { kind: 'triage', title: '9 个 cluster 分诊', subject: { type: 'triage', value: '9 clusters' } }
    expect(recordTitle(rec)).toBe('分诊 9 个聚类')
    expect(recordTitle({ kind: 'triage', title: '分诊 1 个聚类' })).toBe('分诊 1 个聚类')
    setLang('en')
    expect(recordTitle(rec)).toBe('Triage of 9 clusters')
    expect(recordTitle({ kind: 'triage', title: '3 个 cluster 分诊' })).toBe('Triage of 3 clusters')
    expect(recordTitle({ kind: 'triage', title: 'unknown' })).toBe('Alert triage')
  })

  it('一个聚类用单数（英文 "1 cluster"，中文不夹英文）', () => {
    const one = { kind: 'triage', title: '1 个 cluster 分诊', subject: { type: 'triage', value: '1 clusters' } }
    expect(recordTitle(one)).toBe('分诊 1 个聚类')
    setLang('en')
    expect(recordTitle(one)).toBe('Triage of 1 cluster')
    expect(recordTitle({ kind: 'triage', title: '分诊 1 个聚类' })).toBe('Triage of 1 cluster')
  })
})

describe('alertTypeLabel (investigation titles)', () => {
  it('英文界面：模型照抄的中文分类换成英文', () => {
    setLang('en')
    expect(alertTypeLabel('暴力破解 - Password Spraying')).toBe('Brute Force - Password Spraying')
    expect(alertTypeLabel('SQL注入、横向移动')).toBe('SQL Injection, Lateral Movement')
    expect(alertTypeLabel('账号泄漏')).toBe('Account Leak')
    expect(alertTypeLabel('账号泄露')).toBe('Account Leak')
    expect(recordTitle({ kind: 'investigation', title: '暴力破解 - Password Spraying' }))
      .toBe('Brute Force - Password Spraying')
    // an incident report's title is its investigation's alert_type
    expect(recordTitle({ kind: 'incident', title: '暴力破解 - Password Spraying' }))
      .toBe('Brute Force - Password Spraying')
    expect(recordTitle({ kind: 'explain', title: '暴力破解迹象' })).toBe('暴力破解迹象')
  })

  it('换完还有中文就原样留着；英文标题不动', () => {
    setLang('en')
    expect(alertTypeLabel('暴力破解 - 密码喷洒')).toBe('暴力破解 - 密码喷洒')
    expect(alertTypeLabel('Malicious Document / PowerShell Download Cradle'))
      .toBe('Malicious Document / PowerShell Download Cradle')
  })

  it('中文界面不改', () => {
    expect(alertTypeLabel('暴力破解 - Password Spraying')).toBe('暴力破解 - Password Spraying')
    expect(recordTitle({ kind: 'investigation', title: '暴力破解' })).toBe('暴力破解')
  })
})

describe('tacticLabel (kill-chain phases)', () => {
  it('英文界面：括号里有英文就只留英文，否则按战术表换', () => {
    setLang('en')
    expect(tacticLabel('凭证访问 (Credential Access)')).toBe('Credential Access')
    expect(tacticLabel('横向移动（Lateral Movement）')).toBe('Lateral Movement')
    expect(tacticLabel('命令与控制')).toBe('Command and Control')
    expect(tacticLabel('执行 / 持久化')).toBe('Execution / Persistence')
    expect(tacticLabel('数据外泄')).toBe('Exfiltration')
    expect(tacticLabel('Initial Access')).toBe('Initial Access')
    expect(tacticLabel('Credential Access (凭证访问)')).toBe('Credential Access')
    expect(tacticLabel('权限维持')).toBe('Persistence')
    expect(tacticLabel('防御绕过')).toBe('Defense Evasion')
    expect(tacticLabel('数据泄露')).toBe('Exfiltration')
  })

  it('括号里不是战术名（技术号 / 工具）就照常换表', () => {
    setLang('en')
    expect(tacticLabel('凭证访问（T1003）')).toBe('Credential Access (T1003)')
    expect(tacticLabel('执行 (PowerShell)')).toBe('Execution (PowerShell)')
    expect(tacticLabel('持久化 (T1547.001 Registry Run Keys)')).toBe('Persistence (T1547.001 Registry Run Keys)')
    expect(tacticLabel('凭证转储后横向')).toBe('凭证转储后横向')
  })

  it('换完还有中文就原样留着；中文界面不改', () => {
    setLang('en')
    expect(tacticLabel('可疑脚本落地')).toBe('可疑脚本落地')
    setLang('zh')
    expect(tacticLabel('凭证访问 (Credential Access)')).toBe('凭证访问 (Credential Access)')
  })
})

describe('clippedTitle (archived titles hard-cut at 40)', () => {
  it('英文退到上一个空格补省略号；中文直接补', () => {
    expect(clippedTitle('Brute force + scanning attack chain dete')).toBe('Brute force + scanning attack chain…')
    expect(clippedTitle('暴力破解'.repeat(10))).toBe('暴力破解'.repeat(10) + '…')
    expect(clippedTitle('Suspicious PowerShell Download + Credent')).toBe('Suspicious PowerShell Download…')
  })

  it('不是 40 个字符、或已有省略号的不动', () => {
    expect(clippedTitle('Brute Force - Password Spraying')).toBe('Brute Force - Password Spraying')
    expect(clippedTitle('Brute force + scanning attack chain…')).toBe('Brute force + scanning attack chain…')
  })

  it('recordTitle 用它', () => {
    setLang('en')
    expect(recordTitle({ kind: 'explain', title: 'Brute force + scanning attack chain dete' }))
      .toBe('Brute force + scanning attack chain…')
  })
})
