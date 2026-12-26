// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Which index a piece of SPL actually searches, and how to point that same
 * SPL at a different one.
 *
 * The chat page's default is "auto": the analyst does not pin an index, the
 * model writes `index=` into the SPL, and everything after that — the answer
 * header, history replay, 0-hit rescue, "re-run on this index" — reads the
 * index back out of the SPL. A word-boundary written as a literal backspace
 * made that read fail for every query, so the header stayed blank and a click
 * that promised to re-run on one index executed the original SPL unchanged.
 */

// Unquoted values stop at a parenthesis. `(index=auth)` and
// `(index=windows OR index=wineventlog)` are ordinary Splunk grouping;
// swallowing the `)` made the name `auth)` and deleted the closer on rerun.
const UNQUOTED_INDEX = String.raw`[\w*.:-]+`
const INDEX_MENTION = String.raw`\bindex\s*(=|!=|\s+IN)\s*(?:"([^"]*)"|'([^']*)'|\(([^)]*)\)|(${UNQUOTED_INDEX}))`
const INDEX_CLAUSE = String.raw`(\b(?:OR|AND)\s+)?(\bNOT\s+)?\bindex\s*(=|!=|\s+IN)\s*(?:"[^"]*"|'[^']*'|\([^)]*\)|${UNQUOTED_INDEX})`

/*
 * Only double quotes delimit a string in the search command. A single quote is
 * an ordinary character there (`user=O'Brien`); treating it as an opening
 * quote hid every index clause after it.
 */

/** True when `pos` is outside double quotes and `[subsearch]` blocks. */
function isTopLevel(spl: string, pos: number): boolean {
  let quoted = false
  let depth = 0
  for (let i = 0; i < pos && i < spl.length; i++) {
    const ch = spl[i]
    if (quoted) {
      if (ch === '\\') {
        i++
        continue
      }
      if (ch === '"') quoted = false
      continue
    }
    if (ch === '"') {
      quoted = true
      continue
    }
    if (ch === '[') depth++
    else if (ch === ']' && depth > 0) depth--
  }
  return !quoted && depth === 0
}

/**
 * Split off the commands after the search. Only the first segment says which
 * index is searched: an `index` written after a pipe is a field in `where`,
 * `eval` or a `search` filter, and rewriting it breaks that command. A
 * pipeline that starts with `|` (tstats) keeps its first command as the head.
 */
function splitHead(spl: string): { head: string; tail: string } {
  const s = spl.trim()
  let quoted = false
  let depth = 0
  for (let i = s.startsWith('|') ? 1 : 0; i < s.length; i++) {
    const ch = s[i]
    if (quoted) {
      if (ch === '\\') i++
      else if (ch === '"') quoted = false
      continue
    }
    if (ch === '"') quoted = true
    else if (ch === '[') depth++
    else if (ch === ']' && depth > 0) depth--
    else if (ch === '|' && depth === 0) return { head: s.slice(0, i).trim(), tail: s.slice(i).trim() }
  }
  return { head: s, tail: '' }
}

function namesIn(match: RegExpExecArray): string[] {
  const op = match[1] ?? ''
  if (op.includes('!')) return []
  if (/IN/i.test(op)) {
    return (match[4] ?? '')
      .split(',')
      .map((part) => part.trim().replace(/^["']|["']$/g, ''))
      .filter(Boolean)
  }
  const name = match[2] ?? match[3] ?? match[5]
  return name ? [name] : []
}

/**
 * The index (or indexes) the search reads. `NOT index=` / `index!=` are
 * exclusions, not the scope. A clause inside quotes or a subsearch is not the
 * outer search. One name comes back as itself; `*` wins when it is present;
 * several names come back comma-joined so the UI can say it is more than one
 * index.
 */
export function indexFromSpl(fullSpl: string): string | null {
  const spl = splitHead(fullSpl).head
  const names: string[] = []
  const re = new RegExp(INDEX_MENTION, 'gi')
  for (let m = re.exec(spl); m; m = re.exec(spl)) {
    if (!isTopLevel(spl, m.index)) continue
    const before = spl.slice(0, m.index)
    if (/(?:^|\s)NOT\s+$/i.test(before)) continue
    names.push(...namesIn(m))
  }
  const uniq: string[] = []
  for (const name of names) if (!uniq.includes(name)) uniq.push(name)
  if (uniq.length === 0) return null
  if (uniq.includes('*')) return '*'
  if (uniq.length === 1) return uniq[0]
  return uniq.join(',')
}

/** `index=auth`, `index=*`, or `index IN (a,b)`. */
export function indexTerm(index: string): string {
  const names = index.split(',').map((s) => s.trim()).filter(Boolean)
  if (names.length === 0 || (names.length === 1 && names[0] === '*')) return 'index=*'
  if (names.length > 1) return `index IN (${names.join(',')})`
  const name = names[0]
  return /^[\w*.:-]+$/.test(name) ? `index=${name}` : `index="${name.replace(/"/g, '')}"`
}

/** Collapse the gaps a removed clause leaves. Quoted text keeps its spacing. */
function tidy(spl: string): string {
  return spl
    .split(/("(?:[^"\\]|\\.)*")/)
    .map((part, i) => (i % 2 ? part : part.replace(/[ \t]{2,}/g, ' ')))
    .join('')
    .trim()
}

function keywordBefore(spl: string, pos: number): { word: string; start: number } | null {
  let i = pos - 1
  while (i >= 0 && (spl[i] === ' ' || spl[i] === '\t')) i--
  // `(` is a token boundary. `(NOT index=web)` is a grouped exclusion;
  // requiring whitespace here misses that NOT.
  const found = /(?:^|[\s(])(OR|AND|NOT)$/i.exec(spl.slice(0, i + 1))
  if (!found) return null
  const start = i + 1 - found[1].length
  if (start < 0 || !isTopLevel(spl, start)) return null
  return { word: found[1], start }
}

function keywordAfter(spl: string, pos: number): { word: string; end: number } | null {
  const found = /^[ \t]*(OR|AND|NOT)\b/i.exec(spl.slice(pos))
  if (!found) return null
  const start = pos + found[0].length - found[1].length
  if (!isTopLevel(spl, start)) return null
  return { word: found[1], end: pos + found[0].length }
}

/** Parentheses that contain nothing but this span. Quotes and subsearches are not grouping. */
function wrappedSolely(spl: string, start: number, end: number): { start: number; end: number } {
  let s = start
  let e = end
  for (;;) {
    let i = s - 1
    while (i >= 0 && (spl[i] === ' ' || spl[i] === '\t')) i--
    let j = e
    while (j < spl.length && (spl[j] === ' ' || spl[j] === '\t')) j++
    if (!(i >= 0 && spl[i] === '(' && isTopLevel(spl, i) && j < spl.length && spl[j] === ')')) break
    s = i
    e = j + 1
  }
  return { start: s, end: e }
}

/** `NOT index=` and `NOT (index=...)`, including a NOT outside several paren layers. */
function isExclusion(spl: string, match: RegExpExecArray): boolean {
  if (match[2] || /!=/.test(match[0])) return true
  const outer = wrappedSolely(spl, match.index, match.index + match[0].length)
  const kw = keywordBefore(spl, outer.start)
  return !!kw && /^NOT$/i.test(kw.word)
}

/**
 * The operand is nothing but an index clause, optional NOT, and parentheses
 * that wrap only that clause. `(index=fw host=x)` begins with an index and
 * is not this: the host term has to keep the OR in front of the group.
 */
function operandIsOnlyIndex(spl: string, pos: number, matches: Array<{ start: number; end: number }>): boolean {
  let i = pos
  let opened = 0
  const skipSpace = () => {
    while (i < spl.length && (spl[i] === ' ' || spl[i] === '\t')) i++
  }
  skipSpace()
  while (spl[i] === '(') {
    opened++
    i++
    skipSpace()
  }
  if (/^NOT\b/i.test(spl.slice(i)) && isTopLevel(spl, i)) {
    i += 3
    skipSpace()
    while (spl[i] === '(') {
      opened++
      i++
      skipSpace()
    }
  }
  const match = matches.find((m) => m.start === i)
  if (!match) return false
  i = match.end
  while (opened > 0) {
    skipSpace()
    if (spl[i] !== ')') return false
    opened--
    i++
  }
  return true
}

function parenDepth(spl: string, pos: number): number {
  let depth = 0
  let quoted = false
  let bracket = 0
  for (let i = 0; i < pos && i < spl.length; i++) {
    const ch = spl[i]
    if (quoted) {
      if (ch === '\\') {
        i++
        continue
      }
      if (ch === '"') quoted = false
      continue
    }
    if (ch === '"') {
      quoted = true
      continue
    }
    if (ch === '[') {
      bracket++
      continue
    }
    if (ch === ']' && bracket > 0) {
      bracket--
      continue
    }
    if (bracket > 0) continue
    if (ch === '(') depth++
    else if (ch === ')' && depth > 0) depth--
  }
  return depth
}

function hasTermBefore(spl: string, pos: number): boolean {
  let i = pos - 1
  while (i >= 0 && (spl[i] === ' ' || spl[i] === '\t')) i--
  return i >= 0 && spl[i] !== '('
}

function neighborToken(spl: string, from: number, dir: 1 | -1): string | null {
  let i = dir > 0 ? from : from - 1
  while (i >= 0 && i < spl.length && (spl[i] === ' ' || spl[i] === '\t')) i += dir
  if (i < 0 || i >= spl.length) return null
  const ch = spl[i]
  if (ch === '(' || ch === ')' || ch === '|') return ch
  if (dir > 0) return /^[^\s|()]+/.exec(spl.slice(i))?.[0] ?? null
  return /[^\s|()]+$/.exec(spl.slice(0, i + 1))?.[0] ?? null
}

/**
 * `(index=fw host=x)` binds host to that index with an implicit AND.
 * Deleting the clause and keeping the OR in front of the group would search
 * host=x in the default indexes. The clause is replaced with the chosen index
 * instead. A bare `OR host=x` has no index of its own and is left as written.
 */
function implicitAndWithTerm(spl: string, start: number, end: number): boolean {
  if (parenDepth(spl, start) === 0) return false
  const isTerm = (tok: string | null) => !!tok && tok !== '(' && tok !== ')' && tok !== '|' && !/^(OR|AND|NOT)$/i.test(tok)
  return isTerm(neighborToken(spl, end, 1)) || isTerm(neighborToken(spl, start, -1))
}

/**
 * Take a following OR/AND only when leaving it would dangle, or when its
 * right side is an index clause and nothing else. `index=a OR index=b OR
 * (index=c host=x)` keeps the OR in front of the group. `(NOT index=b OR
 * host=x)` still drops the inner OR: the replacement index is prepended
 * outside the parentheses, so the operator would be left dangling inside.
 */
function takeFollowingJoin(
  spl: string,
  spanStart: number,
  keywordEnd: number,
  matches: Array<{ start: number; end: number }>,
  willPrepend: boolean,
): boolean {
  if (operandIsOnlyIndex(spl, keywordEnd, matches)) return true
  if (!hasTermBefore(spl, spanStart) && parenDepth(spl, spanStart) > 0) return true
  if (willPrepend) return false
  return !hasTermBefore(spl, spanStart)
}

/**
 * Span to delete when an index clause is dropped. Every paren layer that
 * contains only that clause goes with it, then the NOT that negated it, then
 * one OR/AND that would otherwise dangle. `now()`, quoted `()` and
 * subsearches are not index clauses, so they stay.
 */
function removalSpan(
  spl: string,
  start: number,
  end: number,
  matches: Array<{ start: number; end: number }>,
  willPrepend: boolean,
): { start: number; end: number } {
  let span = wrappedSolely(spl, start, end)
  const notKw = keywordBefore(spl, span.start)
  if (notKw && /^NOT$/i.test(notKw.word)) span = wrappedSolely(spl, notKw.start, span.end)
  const before = keywordBefore(spl, span.start)
  if (before && /^(OR|AND)$/i.test(before.word)) {
    span = { start: before.start, end: span.end }
  } else {
    const after = keywordAfter(spl, span.end)
    if (after && /^(OR|AND)$/i.test(after.word) && takeFollowingJoin(spl, span.start, after.end, matches, willPrepend)) {
      span = { start: span.start, end: after.end }
    }
  }
  // `(index=a OR index=b)` — the OR is already inside the clause, and the
  // space before it would otherwise sit against the closing paren.
  if (span.start === start) {
    let j = span.end
    while (j < spl.length && (spl[j] === ' ' || spl[j] === '\t')) j++
    if (j < spl.length && spl[j] === ')' && isTopLevel(spl, j)) {
      let k = span.start - 1
      while (k >= 0 && (spl[k] === ' ' || spl[k] === '\t')) k--
      span = { start: k + 1, end: span.end }
    }
  }
  return span
}

/**
 * Point `spl` at `index` only. Top-level `index=` / `index IN` clauses (not
 * inside quotes or a subsearch) are replaced; exclusions go away because the
 * search is no longer on the index they excluded. A search that named no
 * index gets one. A pipeline that already starts with `|` (tstats,
 * inputlookup) is left alone when it has no index clause — prepending a
 * search in front of it would change the command. Commands after the first
 * pipe are kept exactly as written.
 */
export function applyIndexScope(fullSpl: string, index: string): string {
  const { head, tail } = splitHead(fullSpl)
  const scoped = scopeHead(head, index)
  return tail ? `${scoped} ${tail}` : scoped
}

function scopeHead(spl: string, index: string): string {
  const term = indexTerm(index)
  const re = new RegExp(INDEX_CLAUSE, 'gi')
  const matches: Array<{ start: number; end: number; exclusion: boolean }> = []
  for (let m = re.exec(spl); m; m = re.exec(spl)) {
    if (!isTopLevel(spl, m.index)) continue
    matches.push({
      start: m.index,
      end: m.index + m[0].length,
      exclusion: isExclusion(spl, m),
    })
  }
  const willPrepend = !matches.some((m) => !m.exclusion)
  let out = ''
  let cursor = 0
  let placed = false
  for (const match of matches) {
    const drop = match.exclusion || placed
    const indexAt = match.start + (/\bindex\b/i.exec(spl.slice(match.start, match.end))?.index ?? 0)
    if (drop && !match.exclusion && implicitAndWithTerm(spl, indexAt, match.end)) {
      // The match includes a leading OR/AND. Replace only `index=...`, or
      // `(index=a OR index=b host=x)` collapses into one AND.
      const at = Math.max(indexAt, cursor)
      if (at < match.end) {
        out += spl.slice(cursor, at)
        out += term
        cursor = match.end
      }
      continue
    }
    const span = drop ? removalSpan(spl, match.start, match.end, matches, willPrepend) : match
    if (span.start < cursor) span.start = cursor
    out += spl.slice(cursor, span.start)
    if (!drop) {
      out += term
      placed = true
    }
    cursor = span.end
  }
  out += spl.slice(cursor)
  out = tidy(out)
  if (placed || /^\|/.test(spl.trim())) return placed ? out : spl.trim()
  const search = /^search\b/i.exec(out)
  if (search) {
    const rest = out.slice(search[0].length).trim()
    return tidy(`search ${term}${rest ? ` ${rest}` : ''}`)
  }
  return tidy(`${term} ${out}`)
}

/**
 * Index to show and run for one turn. A pin the analyst chose wins; otherwise
 * the index written in the SPL. `fromSpl` is how the header says the index
 * was picked for them.
 */
export function resolveTurnIndex(
  pinned: string | null | undefined,
  spl: string,
): { index: string | null; fromSpl: boolean } {
  const pin = pinned?.trim() ?? ''
  if (pin) return { index: pin, fromSpl: false }
  const written = indexFromSpl(spl)
  return { index: written, fromSpl: Boolean(written) }
}

/** Index a replayed turn ran on: the one in its SPL, else the page's current pin. */
export function replayTurnIndex(spl: string, fallback: string): string {
  return indexFromSpl(spl) || fallback
}
