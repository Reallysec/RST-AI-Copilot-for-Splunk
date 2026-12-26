// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
// Writes the license notices of every production npm dependency (the Vite
// bundle strips them) to ../appserver/static/copilot_ui/THIRD-PARTY-LICENSES.txt.
// Runs after `vite build` (emptyOutDir would delete it otherwise).
//
// ponytail: the production tree from package-lock.json is a superset of what
// the bundle actually contains (e.g. tailwindcss itself) — over-listing is safe.
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const out = join(root, '..', 'appserver', 'static', 'copilot_ui', 'THIRD-PARTY-LICENSES.txt')
const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'))

const sections = []
for (const [path, meta] of Object.entries(lock.packages)) {
  if (!path || meta.dev) continue
  const dir = join(root, path)
  if (!existsSync(dir)) continue // optional platform package not installed => not bundled
  const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'))
  const repo = typeof pkg.repository === 'string' ? pkg.repository : pkg.repository?.url
  const files = readdirSync(dir).filter((f) => /^(licen[cs]e|copying|notice)/i.test(f)).sort()
  const texts = files.map((f) => `--- ${f} ---\n${readFileSync(join(dir, f), 'utf8').trim()}`)
  sections.push([
    `${pkg.name}@${pkg.version}`,
    `License: ${pkg.license ?? meta.license ?? 'UNKNOWN'}`,
    ...(repo ? [`Source: ${repo}`] : []),
    ...(texts.length ? texts : ['(no license file in the package; see the source repository)']),
  ].join('\n'))
}
sections.sort()

writeFileSync(out, [
  'Third-party software bundled in the RST AI Copilot for Splunk web UI\n' +
    '(appserver/static/copilot_ui). Font files (Geist, Geist Mono, Inter) are\n' +
    'licensed under the SIL Open Font License 1.1; texts below.',
  ...sections,
].join('\n\n' + '='.repeat(78) + '\n\n') + '\n')
console.log(`third-party licenses: ${sections.length} packages -> ${out}`)
