// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
/*
 * Splunk Web 按 `/static/@<web-build>-<app-build>/…` 缓存 App 静态资源，docker cp
 * 新 bundle / loader 之后浏览器仍拿到旧文件。原来走 `/_bump` 换 web-build；容器
 * 掉成 Free license 后 `/_bump` 返回 Forbidden，改成给 App 的 build 号 +1（写
 * `local/app.conf [install] build`）再从容器内 `_reload` App —— URL 就变了。
 *   cd frontend && node scripts/bump_static.mjs            # 默认容器 rst-splunk-10
 */
import { execFileSync } from 'node:child_process'

const C = process.env.SPLUNK_CONTAINER || 'rst-splunk-10'
const APP = '/opt/splunk/etc/apps/rst_splunk_ai_copilot'
const AUTH = `${process.env.SPLUNK_ADMIN_USER || 'admin'}:${process.env.SPLUNK_ADMIN_PASS || 'changeme'}`
const sh = (cmd, user = 'splunk') =>
  execFileSync('docker', ['exec', '-u', user, C, 'sh', '-c', cmd], { encoding: 'utf8', env: { ...process.env, MSYS_NO_PATHCONV: '1' } }).trim()

const cur = Number(sh(`grep -s '^build' ${APP}/local/app.conf | sed 's/.*= *//'`) || 0)
const next = cur + 1
sh(`printf '[install]\\nbuild = ${next}\\n' > ${APP}/local/app.conf`)
const code = sh(`curl -sk -u '${AUTH}' -o /dev/null -w '%{http_code}' https://127.0.0.1:8089/services/apps/local/rst_splunk_ai_copilot/_reload`, 'root')
console.log(`app build ${cur} -> ${next}, _reload HTTP ${code}`)
