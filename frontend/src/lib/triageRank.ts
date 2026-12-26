// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/* A cluster the model left unrated (rated === false) has no rank or attack
   intent — the backend sends null for both (older records may still carry the
   999 / "unknown" placeholders). Show "—" and keep it after every rated one. */
type Ranked = { priority_rank?: number | null; attack_intent?: string | null; rule_id?: string; rated?: boolean }

export const NO_VALUE = '—'

const unrated = (c: Ranked) => c.rated === false || c.priority_rank == null

export function rankLabel(c: Ranked): string {
  return unrated(c) ? NO_VALUE : `#${c.priority_rank}`
}

export function intentLabel(c: Ranked): string {
  return c.rated === false ? NO_VALUE : c.attack_intent || c.rule_id || ''
}

export function rankSortValue(c: Ranked): number {
  return unrated(c) ? Number.MAX_SAFE_INTEGER : Number(c.priority_rank)
}

export const byRank = (a: Ranked, b: Ranked) => rankSortValue(a) - rankSortValue(b)
