// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { expect, test, type Page } from '@playwright/test'

/** 更新说明：更新前、更新后提示、更新记录。Splunk REST 全部由替身应答。 */

test.use({ locale: 'zh-CN' })

const note = (v: string, pre = '') => ({
  version: v, published_at: '2026-12-01T00:00:00Z',
  notes_zh: `${pre ? `### 升级前请注意\n\n- ${pre}\n\n` : ''}### 新增\n\n- 新增内容 ${v}`, notes_en: `- added ${v}`,
})
const record = (from: string, to: string, result: string, extra = {}) => ({
  from, to, at: 1790000000, result, user: 'ada', method: 'online', notes: [note(to)], ...extra,
})

async function stub(page: Page, history: object, status: object = {}) {
  const posts: string[] = []
  await page.route('**/splunkd/**', async (route) => {
    const req = route.request()
    const url = new URL(req.url())
    const content = url.pathname.includes('authentication/current-context')
      ? { username: 'ada', roles: ['admin'] }
      : url.pathname.includes('/admin/copilot_state')
        ? { version: '1', accepted: '1' }
        : url.pathname.includes('/admin/copilot_update')
          ? {
              history: JSON.stringify({ records: [], recent: [], notice: null, ...history }),
              status: JSON.stringify({
                current: '2.0.1', variant: 'fallback', blocked: null, job: null, offer: null, check_error: null, ...status,
              }),
            }
          : {}
    if (req.method() === 'POST' && url.pathname.includes('/admin/copilot_update')) posts.push(req.postData() ?? '')
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ entry: [{ content }] }) })
  })
  return posts
}

test('before an update: notes of every version, precautions on top and in the confirmation', async ({ page }, info) => {
  const posts = await stub(page, { recent: [note('2.0.1')] }, {
    offer: { version: '2.0.3', newer: true, size: 1, notes: [note('2.0.3'), note('2.0.2', '先备份')] },
  })
  await page.goto('/#/settings')
  const notes = page.getByTestId('update-notes')
  await expect(notes).toContainText('新增内容 2.0.3')
  await expect(notes).toContainText('新增内容 2.0.2')
  await expect(notes.getByRole('alert')).toContainText('先备份')
  await notes.scrollIntoViewIfNeeded()
  await page.screenshot({ path: `e2e/shots/update-notes-${info.project.name}.png` })
  await page.getByRole('button', { name: '更新到 2.0.3' }).click()
  const dialog = page.getByRole('alertdialog')
  await expect(dialog).toContainText('从 2.0.1 更新到 2.0.3')
  await expect(dialog).toContainText('先备份')
  expect(posts).toEqual([])
  await page.screenshot({ path: `e2e/shots/update-confirm-${info.project.name}.png` })
  await dialog.getByRole('button', { name: '更新到 2.0.3' }).click()
  await expect.poll(() => posts.some((p) => p.includes('op=download'))).toBe(true)
})

test('an offer without notes says so and can still be installed', async ({ page }) => {
  await stub(page, {}, { offer: { version: '2.0.3', newer: true, size: 1 } })
  await page.goto('/#/settings')
  await expect(page.getByTestId('update-notes')).toContainText('没有取到更新说明')
  await expect(page.getByRole('button', { name: '更新到 2.0.3' })).toBeEnabled()
})

test('the history opens only the latest update', async ({ page }, info) => {
  await stub(page, {
    records: [
      record('2.0.3', '2.0.4', 'failed', { error: '磁盘已满' }),
      record('2.0.2', '2.0.3', 'success'),
      record('2.0.2', '2.0.3', 'failed', { error: '网络中断' }),
    ],
  }, { blocked: 'splunkbase' })
  await page.goto('/#/settings')
  const rows = page.getByTestId('update-history')
  await expect(rows.locator('[aria-expanded="true"]')).toHaveCount(1)
  await expect(rows.locator('[aria-expanded="false"]')).toHaveCount(2)
  await expect(rows).toContainText('磁盘已满')
  await expect(rows).toContainText('当前仍是 2.0.3')
  await expect(rows).toContainText('新增内容 2.0.4')
  await expect(rows).not.toContainText('新增内容 2.0.3')
  await expect(page.getByTestId('update-notes')).toHaveCount(0)
  await rows.getByRole('button').nth(2).click()
  await expect(rows).toContainText('网络中断')
  await expect(rows.getByText('当前仍是')).toHaveCount(1)
  await expect(page.getByRole('link', { name: '查看全部版本' }))
    .toHaveAttribute('href', 'https://github.com/Reallysec/RST-AI-Copilot-for-Splunk/releases')
  await rows.scrollIntoViewIfNeeded()
  await page.screenshot({ path: `e2e/shots/update-history-${info.project.name}.png` })
})

test('after an update administrators see one notice', async ({ page }, info) => {
  const posts = await stub(page, { notice: { from: '2.0.1', to: '2.0.3', notes: [note('2.0.3'), note('2.0.2', '先备份')] } })
  await page.goto('/#/')
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('已从 2.0.1 更新到 2.0.3')
  await expect(dialog).toContainText('新增内容 2.0.2')
  await page.screenshot({ path: `e2e/shots/update-notice-${info.project.name}.png` })
  await dialog.getByRole('button', { name: '知道了' }).click()
  await expect(dialog).toHaveCount(0)
  await expect.poll(() => posts.some((p) => p.includes('op=ack') && p.includes('to=2.0.3'))).toBe(true)
})

test('the notice survives requests that fail at first', async ({ page }) => {
  await stub(page, { notice: { from: '2.0.1', to: '2.0.3', notes: [note('2.0.3')] } })
  const start = Date.now()
  let failed = 0
  await page.route('**/admin/copilot_update**', async (route) => {
    // Every request of the first seconds fails; dev mode mounts twice and sends two.
    if (Date.now() - start > 4_000) return route.fallback()
    failed += 1
    await route.fulfill({ status: 503, contentType: 'application/json', body: '{}' })
  })
  await page.goto('/#/')
  await expect(page.getByRole('dialog')).toContainText('已从 2.0.1 更新到 2.0.3', { timeout: 15_000 })
  expect(failed).toBeGreaterThan(0)
  expect(Date.now() - start).toBeGreaterThan(4_000)
})
