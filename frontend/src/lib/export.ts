// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Clipboard + file-export helpers shared by the result pages. SOC analysts
 * routinely move AI output into tickets, SOAR, or a colleague's inbox — so
 * every structured result should be copyable as JSON and exportable as a file.
 */

/** Copy text to the clipboard, with a legacy execCommand fallback for older
 * Splunk-embedded webviews where navigator.clipboard is unavailable. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    /* fall through to legacy path */
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

/** Trigger a browser download of `content` as `filename`. */
export function downloadFile(filename: string, content: string, mime = 'application/octet-stream'): void {
  try {
    const blob = new Blob([content], { type: `${mime};charset=utf-8` })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = filename
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  } catch {
    /* ignore — export is best-effort */
  }
}

export function downloadJson(filename: string, data: unknown): void {
  downloadFile(filename, JSON.stringify(data, null, 2), 'application/json')
}

function csvCell(v: unknown): string {
  if (v == null) return ''
  let s: string
  if (typeof v === 'object') {
    try {
      s = JSON.stringify(v)
    } catch {
      s = String(v)
    }
  } else {
    s = String(v)
  }
  // Quote if it contains comma, quote, or newline; escape embedded quotes.
  if (/[",\r\n]/.test(s)) {
    s = '"' + s.replace(/"/g, '""') + '"'
  }
  return s
}

/** Flatten an array of flat objects to CSV. Columns are the union of keys,
 * in first-seen order, so heterogeneous rows still line up.
 *
 * `Array<object>`, not `Array<Record<string, unknown>>`: callers pass declared
 * interfaces (FeedbackCase, BaselineResult, ...) which have no index signature
 * and so aren't assignable to Record — even though this only ever reads their
 * keys. The one cast below is where that reading happens. */
export function toCsv(rows: Array<object>): string {
  if (!rows.length) return ''
  const cols: string[] = []
  for (const r of rows) {
    for (const k of Object.keys(r)) if (!cols.includes(k)) cols.push(k)
  }
  const head = cols.map(csvCell).join(',')
  const body = rows
    .map((r) => cols.map((c) => csvCell((r as Record<string, unknown>)[c])).join(','))
    .join('\r\n')
  return `${head}\r\n${body}`
}

/** A timestamp-free stable-ish slug for filenames (no Date in some sandboxes). */
export function exportName(base: string, ext: string): string {
  return `${base}.${ext}`
}
