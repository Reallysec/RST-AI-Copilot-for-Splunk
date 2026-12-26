// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * 模型在列表项前自己写了序号（"1. Verify…"、"（2）封禁…"、"第3步、…"），界面又给每项
 * 编号，就成了「1  1. Verify…」。渲染时去掉模型写的那个；"4625 failed logons"、
 * "10.10.20.57 …"、"3.5 GB"、"1.x versions"、「第3条规则命中…」不是序号，原样保留。
 * 只认 ASCII 数字，跟报告那边（copilot_incident.strip_ordinal）一致。只动显示文本，
 * 列表下标（evidence_check / spl_check 按位置对应）不受影响。
 */
const LEADING_ORDINAL = /^\s*(?:[0-9]{1,2}[.)、．](?![0-9]|x(?![A-Za-z0-9_]))|[（(][0-9]{1,2}[)）]|第[0-9]{1,2}[条步项](?:[、：:]|\s))\s*/

export function stripOrdinal<T>(item: T): T {
  if (typeof item !== 'string') return item
  const out = item.replace(LEADING_ORDINAL, '')
  return (out || item) as T
}
