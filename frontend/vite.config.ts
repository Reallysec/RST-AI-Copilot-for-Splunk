// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { tanstackRouter } from '@tanstack/router-plugin/vite'
import path from 'node:path'

// Bundle ships inside the Splunk App at appserver/static/copilot_ui/.
// Splunk Web serves it from /static/app/rst_splunk_ai_copilot/copilot_ui/.
// base='./' so generated asset URLs stay relative.
export default defineConfig({
  base: './',
  // Splunk Web 页面里有 RequireJS：UMD 包（recharts 依赖的 decimal.js-light 等）
  // 看到 define.amd 就走 define() 注册而不设 module.exports，import 出来的
  // `.default` 是 undefined → "q.default is not a constructor"。构建期把
  // define.amd 替换成 undefined，UMD 落到 CommonJS 分支。
  define: { 'define.amd': 'undefined' },
  plugins: [
    /* 必须排在 react() 前面：它要先把 src/routes/ 扫成 routeTree.gen.ts，
       react 插件才有完整的模块图可编译。每条路由的组件是单独一个 chunk。 */
    tanstackRouter({ target: 'react', autoCodeSplitting: true }),
    react(),
    tailwindcss(),
  ],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    // src/lib/licenseTerms.ts bundles ../LICENSE-COMMERCIAL.md (?raw); the dev server must be allowed to read it.
    fs: { allow: ['.', '../LICENSE-COMMERCIAL.md'] },
  },
  build: {
    outDir: '../appserver/static/copilot_ui',
    emptyOutDir: true,
    cssCodeSplit: false,
    rollupOptions: {
      output: {
        entryFileNames: 'index.js',
        chunkFileNames: '[name]-[hash].js',
        assetFileNames: (asset) => {
          if (asset.name && asset.name.endsWith('.css')) return 'index.css'
          return '[name]-[hash][extname]'
        },
      },
    },
  },
})
