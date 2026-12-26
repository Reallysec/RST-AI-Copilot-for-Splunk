// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/** The chat answer header's count label: statistics rows for an aggregate
    result, events otherwise, with the singular form for exactly one. */
export function resultCountKey(stats: boolean, n: number): 'aggGroups' | 'aggGroupsOne' | 'hitCount' | 'hitCountOne' {
  if (stats) return n === 1 ? 'aggGroupsOne' : 'aggGroups'
  return n === 1 ? 'hitCountOne' : 'hitCount'
}
