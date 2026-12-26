// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { getLang, translate } from '@/lib/i18n'
import { analysisCopy } from '@/locales/analysis'
import { libCopy } from '@/locales/lib'

/**
 * 从一条归档记录接出一个能直接问的问题。
 *
 * `subject` 是 `{type, value}`：调查记录里是受影响资产（host / ip / user…），
 * 结果解读记录里是当初那句问题（type=query）或日志类型（type=log），分诊记录里是「N clusters」—— 最后这种接不出
 * 问题，返回 null，按钮就不显示。
 */
export function followUpQuestion(rec: { kind: string; subject?: { type?: string; value?: string } }): string | null {
  const type = rec.subject?.type ?? ''
  const value = (rec.subject?.value ?? '').trim()
  if (!value) return null
  if (type === 'triage') return null
  if (type === 'query') return value
  return translate(libCopy, 'afSubjectQuestion', { value })
}

/*
 * 调查标题就是模型给的 alert_type。调查提示词里 alert_type 的示例值是中文分类
 * （暴力破解、SQL 注入、横向移动……），英文模式下模型照抄了中文分类再接英文，
 * 存成了「暴力破解 - Password Spraying」。后端已在英文指令里点名 alert_type；
 * 已归档的记录在这一层补：英文界面里把这些分类词换成英文，换完不再含中文才用
 * （整条中文的记录换一半只会更乱，原样留着）。
 */
const ALERT_TYPE_EN: [RegExp, string][] = [
  [/暴力破解/g, 'Brute Force'],
  [/SQL\s*注入/g, 'SQL Injection'],
  [/横向移动/g, 'Lateral Movement'],
  [/可疑外联/g, 'Suspicious Outbound Connection'],
  [/内网扫描/g, 'Internal Network Scan'],
  [/Webshell\s*上传/gi, 'Webshell Upload'],
  [/账号泄[漏露]/g, 'Account Leak'],
  [/异常登录/g, 'Anomalous Login'],
  [/\s*、\s*/g, ', '],
]
const CJK = /[\u3000-\u303f\u3400-\u9fff\uff00-\uffef]/

/** English UI only: `s` with `table`'s Chinese terms in English, or `s` as stored
 *  when anything Chinese is left. */
function enLabel(s: string, table: [RegExp, string][]): string {
  if (getLang() !== 'en' || !CJK.test(s)) return s
  const out = table.reduce((acc, [zh, en]) => acc.replace(zh, en), s)
  return CJK.test(out) ? s : out
}

export function alertTypeLabel(alertType: string): string {
  return enLabel(alertType, ALERT_TYPE_EN)
}

/*
 * 攻击链阶段名：旧记录（英文指令点名之前）存的是中文 ATT&CK 战术名，常见写法
 * 「凭证访问 (Credential Access)」。英文界面里有括号英文就只留括号里的，否则按
 * 战术表换；换完还有中文就原样留着，中文界面不动。
 */
const TACTIC_EN: [RegExp, string][] = [
  [/初始访问/g, 'Initial Access'],
  [/执行/g, 'Execution'],
  [/持久化/g, 'Persistence'],
  [/权限提升/g, 'Privilege Escalation'],
  [/防御(?:规避|绕过)/g, 'Defense Evasion'],
  [/权限维持/g, 'Persistence'],
  [/凭[证据]访问/g, 'Credential Access'],
  [/横向移动/g, 'Lateral Movement'],
  [/命令[与和]控制/g, 'Command and Control'],
  [/数据(?:外泄|渗出|泄漏|泄露)/g, 'Exfiltration'],
  [/资源开发/g, 'Resource Development'],
  [/发现/g, 'Discovery'],
  [/收集/g, 'Collection'],
  [/影响/g, 'Impact'],
  [/侦察/g, 'Reconnaissance'],
  [/\s*[/、]\s*/g, ' / '],
  [/\s*（\s*/g, ' ('],
  [/\s*）/g, ')'],
]
const TACTICS = new Set(TACTIC_EN.map(([, en]) => en).filter((en) => /^[A-Z]/.test(en)).map((en) => en.toLowerCase()))
const PAREN = /^([^()（）]*)[（(]\s*([^()（）]*?)\s*[)）]\s*$/

export function tacticLabel(phase: string): string {
  if (getLang() !== 'en' || !CJK.test(phase)) return phase
  // 「凭证访问 (Credential Access)」只留括号里的战术名；括号里是技术号 / 工具名
  // （T1003、PowerShell）不算，照常换表。「Credential Access (凭证访问)」留前半。
  const [, head = '', paren = ''] = PAREN.exec(phase) ?? []
  if (TACTICS.has(paren.toLowerCase())) return paren
  if (head.trim() && !CJK.test(head)) return head.trim()
  return enLabel(phase, TACTIC_EN)
}

/*
 * 归档标题后端按 40 个字符硬截（2.0.17 之前），英文会断在词中间、也没有省略号
 * （"…attack chain dete"）。正好 40 个字符的就当被截过：英文退到上一个空格，
 * 补「…」。新记录后端已按词截好（copilot_analysis._title）。
 */
const OLD_TITLE_CLIP = 40
// a cut that ends on a joiner ("Download + Credential" cut to "Download +") drops it
const TRAILING_JOINERS = /[\s+\-/–—,;:]+$/

export function clippedTitle(title: string): string {
  if (title.length !== OLD_TITLE_CLIP || title.endsWith('…')) return title
  const cut = title.lastIndexOf(' ')
  const head = /\w$/.test(title) && cut > OLD_TITLE_CLIP / 2 ? title.slice(0, cut) : title
  return `${head.replace(TRAILING_JOINERS, '')}…`
}

/**
 * 归档记录的标题。
 *
 * 后端从模型输出里取 `alert_type`，取不到就写字符串 "unknown" —— 归档里于是躺着
 * 一批标题就是 unknown 的记录（实测：ES 里查不到对应原始事件时模型会略过这个
 * 字段）。这些记录已经写进索引了，改后端也追不回来，所以在渲染这一层兜：能用
 * 主体就用主体，再不行按类型说一句中文。
 *
 * 分诊记录的标题后端写死成中文（旧记录「N 个 cluster 分诊」，现在「分诊 N 个聚类」），
 * 英文界面也照样显示中文；旧记录已在 KV 里，所以同样在这一层按当前语言重拼。
 * N 从主体「N clusters」取，取不到再从标题里抠。N = 1 用单数文案。
 */
export function recordTitle(rec: {
  kind?: string
  title?: string
  subject?: { type?: string; value?: string }
}): string {
  const t = (rec.title ?? '').trim()
  if (rec.kind === 'triage') {
    const n = /^(\d+)\s*clusters?\b/.exec(rec.subject?.value ?? '')?.[1]
      ?? /^(\d+) 个 cluster/.exec(t)?.[1] ?? /^分诊 (\d+) 个聚类/.exec(t)?.[1]
    if (n) return n === '1' ? translate(analysisCopy, 'triageTitleOne') : translate(analysisCopy, 'triageTitle', { n })
  }
  // An incident report's title is its investigation's alert_type, so it maps the same way.
  if (t && t.toLowerCase() !== 'unknown') {
    return rec.kind === 'investigation' || rec.kind === 'incident' ? alertTypeLabel(clippedTitle(t)) : clippedTitle(t)
  }
  const value = (rec.subject?.value ?? '').trim()
  if (value && (rec.subject?.type ?? '') !== 'triage') return value
  return translate(analysisCopy, rec.kind === 'triage' ? 'detailTriage' : 'detailInvestigation')
}
