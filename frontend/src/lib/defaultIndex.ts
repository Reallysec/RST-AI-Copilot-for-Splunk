// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Which index a fresh install should start on.
 *
 * the Elastic edition hardcoded `kibana_sample_data_logs` everywhere and customers never had
 * it. Same trap here with `main`: a customer's real log store is whatever index
 * is busiest, so ask splunkd and take that. The saved preference always wins;
 * `main` stays only as the last-resort literal.
 */

import { api } from '@/lib/api'
import { getPrefs } from '@/lib/prefs'

const FALLBACK = 'main'

/** Synchronous best guess for the first paint: the user's saved default, else ''. */
export function cachedDefaultIndex(): string {
  return getPrefs().defaultIndex || ''
}

/**
 * Resolve the index to preselect. The saved preference always wins; otherwise
 * take the busiest non-internal index (`_internal`, `_audit` … start with `_`).
 */
export async function resolveDefaultIndex(): Promise<string> {
  const pref = getPrefs().defaultIndex
  if (pref) return pref
  try {
    const { indices } = await api.indices()
    const usable = indices
      .filter((i) => !i.name.startsWith('_') && !i.name.startsWith('.'))
      .sort((a, b) => (b.doc_count ?? 0) - (a.doc_count ?? 0))
    if (usable[0]) return usable[0].name
  } catch {
    /* splunkd unreachable — the picker stays on the fallback. */
  }
  return FALLBACK
}
