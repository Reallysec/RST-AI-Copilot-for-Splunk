// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { expect, test } from '@playwright/test'

/** 开源构建（没有 bin/ee/）装不了许可：许可页只说明当前版本，不给激活表单和试用入口。 */

test.use({ locale: 'zh-CN' })

for (const canActivate of [true, false]) {
  test(`license page, can_activate=${canActivate}`, async ({ page }) => {
    await page.route('**/splunkd/**', async (route) => {
      const path = new URL(route.request().url()).pathname
      const content = path.includes('authentication/current-context')
        ? { username: 'ada', roles: ['admin'] }
        : path.includes('/admin/copilot_state')
          ? { version: '1', accepted: '1' }
          : path.includes('/admin/copilot_lic')
            ? { installed: 'false', edition: 'community', entitled: '{}', can_activate: String(canActivate) }
            : {}
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ entry: [{ content }] }) })
    })
    await page.goto('/#/license')
    await expect(page.locator('#editions')).toBeVisible()
    await expect(page.getByTestId('license-current')).toHaveCount(canActivate ? 0 : 1)
    await expect(page.locator('main textarea')).toHaveCount(canActivate ? 1 : 0)
    await expect(page.getByRole('tab')).toHaveCount(canActivate ? 2 : 0)
    await expect(page.locator('a[href$="/trial"]')).toHaveCount(canActivate ? 1 : 0)
  })
}
