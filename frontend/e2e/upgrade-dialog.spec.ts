// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { expect, test } from '@playwright/test'

/**
 * 升级弹窗里的试用入口。兄弟产品都放在同一处：弹窗里「到官网申请试用」这一行
 * 就是外链，新标签页打开官网的试用页。Splunk REST 全部由替身应答。
 */

test.use({ locale: 'zh-CN' })

test('the upgrade dialog links to the trial page on reallysec.com', async ({ page }, testInfo) => {
  await page.route('**/splunkd/**', async (route) => {
    const path = new URL(route.request().url()).pathname
    const content = path.includes('authentication/current-context')
      ? { username: 'ada', roles: ['rst_copilot_analyst'] }
      : path.includes('/admin/copilot_state')
        ? { version: '1', accepted: '1' }
        : {}
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ entry: [{ content }] }) })
  })
  await page.goto('/#/')
  await expect(page.getByRole('textbox', { name: '向 Copilot 提问' })).toBeVisible()

  await page.evaluate(() => {
    window.dispatchEvent(new CustomEvent('rst:upgrade-needed', { detail: { feature: 'incident_report' } }))
  })
  const dialog = page.getByRole('dialog')
  await expect(dialog).toBeVisible()
  const trial = dialog.getByRole('link', { name: /到官网申请试用/ })
  await expect(trial).toHaveAttribute('href', 'https://reallysec.com/products/splunk-ai-copilot/trial')
  await expect(trial).toHaveAttribute('target', '_blank')
  await page.screenshot({ path: `e2e/shots/upgrade-dialog-${testInfo.project.name}.png` })
})
