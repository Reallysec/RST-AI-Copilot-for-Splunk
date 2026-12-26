// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { defineConfig } from 'vitest/config'
import path from 'node:path'

// Node env: tests are pure logic (i18n dict integrity). Anything touching the
// DOM (api.ts, components) would need jsdom + mocks -- add that env per-file if
// such tests are introduced, rather than paying for it globally.
export default defineConfig({
  resolve: {
    alias: { '@': path.resolve(__dirname, './src') },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
  },
})
