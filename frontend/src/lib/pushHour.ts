// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/**
 * Reports are generated at the UTC day boundary; a push is due at the first
 * `hour`:00 in `tz` at or after it (backend push_due_at). In a zone ahead of
 * UTC, an hour earlier than the local time of UTC midnight therefore fires on
 * the NEXT local day. Returns that local boundary ("08:00", "05:30") when it
 * applies, else null (zone at/behind UTC, later hour, or a tz the browser
 * can't resolve). The offset is taken at today's UTC midnight, so DST follows.
 */
export function pushNextDayBoundary(hour: number, tz: string, now: Date = new Date()): string | null {
  const midnight = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()))
  let parts: Intl.DateTimeFormatPart[]
  try {
    parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz.trim() || 'UTC', day: 'numeric', hour: 'numeric', minute: 'numeric', hourCycle: 'h23',
    }).formatToParts(midnight)
  } catch {
    return null
  }
  const get = (type: string) => Number(parts.find((p) => p.type === type)?.value)
  // a zone behind UTC is still on the previous local day at UTC midnight
  if (get('day') !== midnight.getUTCDate()) return null
  const h = get('hour')
  const m = get('minute')
  if (hour * 60 >= h * 60 + m) return null
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}`
}
