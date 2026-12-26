// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import type { EvidenceCheck, EvidenceSection } from '@/lib/api/investigate'

/** The unmatched claim values for one report item, or null when it checked out
 *  (or the record predates the evidence check). */
export function unverifiedValues(
  check: EvidenceCheck | undefined,
  section: EvidenceSection,
  index: number,
): string[] | null {
  // Archived records come back from KV as-is: tolerate a malformed check.
  const items = Array.isArray(check?.items) ? check.items : []
  const hit = items.find((i) => i?.section === section && i?.index === index)
  return hit && Array.isArray(hit.values) ? hit.values.map(String) : null
}
