// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { expect, test } from '@playwright/test'

/**
 * <html lang> 要跟界面语言一致：index.html 写死 zh-CN，英文浏览器第一次打开时
 * 不能还是 zh-CN（读屏会用中文语音读英文）。Splunk REST 全部由替身应答。
 */

test.beforeEach(async ({ page }) => {
  await page.route('**/splunkd/**', async (route) => {
    const path = new URL(route.request().url()).pathname
    const content = path.includes('authentication/current-context')
      ? { username: 'ada', roles: ['rst_copilot_analyst'] }
      : path.includes('/admin/copilot_state')
        ? { version: '1', accepted: '1' }
        : {}
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ entry: [{ content }] }) })
  })
})

test.describe('English browser', () => {
  test.use({ locale: 'en-US' })
  test('the page is marked English on first load', async ({ page }) => {
    await page.goto('/#/')
    await expect(page.getByRole('textbox', { name: 'Ask the copilot' })).toBeVisible()
    await expect(page.locator('html')).toHaveAttribute('lang', 'en')
    await expect(page.locator('html')).toHaveAttribute('xml:lang', 'en')
  })
})

test.describe('Chinese browser', () => {
  test.use({ locale: 'zh-CN' })
  test('the page stays marked Chinese', async ({ page }) => {
    await page.goto('/#/')
    await expect(page.getByRole('textbox', { name: '向 Copilot 提问' })).toBeVisible()
    await expect(page.locator('html')).toHaveAttribute('lang', 'zh-CN')
  })
})
