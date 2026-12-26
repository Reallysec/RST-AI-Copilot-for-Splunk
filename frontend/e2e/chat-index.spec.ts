// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
import { expect, test, type Page, type Route } from '@playwright/test'

/**
 * 首页「直接问」这条旅程。Splunk REST 全部由本文件替身应答，不连搜索头、
 * 不调模型：生成和执行的请求体、应答都在这里。
 *
 * 替身覆盖的是浏览器发出的 admin_external / splunkd 调用。业务结果用页面上
 * 的索引名、结果行，以及刷新后重新打开的会话来断言。
 */

const QUESTION = '最近有哪些失败登录'
const SPL = 'search index=* earliest=-24h Failed password'

function ok(content: Record<string, unknown>) {
  return {
    status: 200,
    contentType: 'application/json',
    body: JSON.stringify({ entry: [{ content }] }),
  }
}

function fail(text: string) {
  return {
    status: 500,
    contentType: 'application/json',
    body: JSON.stringify({ messages: [{ type: 'ERROR', text }] }),
  }
}

async function installSplunk(page: Page, opts: { failQueries: number }) {
  const previews: string[] = []
  let queries = 0
  let stored: { question: string; spl: string } | null = null
  const now = Math.floor(Date.now() / 1000)

  const handle = async (route: Route) => {
    const url = new URL(route.request().url())
    const path = url.pathname
    const method = route.request().method()
    const params = method === 'GET' ? url.searchParams : new URLSearchParams(route.request().postData() ?? '')

    if (path.includes('authentication/current-context')) {
      await route.fulfill(ok({ username: 'ada', roles: ['rst_copilot_analyst'] }))
      return
    }
    if (path.includes('/admin/copilot_conversations') && method === 'GET') {
      const threads = stored
        ? [{ thread_id: 'thr-1', turns: 1, first_question: stored.question, last_question: stored.question, first_ts: now, last_ts: now }]
        : []
      await route.fulfill(ok({ threads: JSON.stringify(threads) }))
      return
    }
    if (path.includes('/admin/copilot_conversations') && params.get('op') === 'get') {
      const turns = stored
        ? [{ ts: now, question: stored.question, spl: stored.spl, confidence: 'high' }]
        : []
      await route.fulfill(ok({ turns: JSON.stringify(turns) }))
      return
    }
    if (path.includes('/admin/copilot_nl2spl') && params.get('name') === 'query') {
      queries += 1
      if (queries <= opts.failQueries) {
        await route.fulfill(fail('模型暂时没有回应'))
        return
      }
      const question = params.get('natural_language') ?? QUESTION
      stored = { question, spl: SPL }
      await route.fulfill(ok({
        spl: SPL,
        explanation: '在全部日志里找失败登录。',
        confidence: 'high',
        refused: '0',
        thread_id: 'thr-1',
        prompt_version: 't',
      }))
      return
    }
    if (path.includes('/admin/copilot_preview')) {
      const spl = params.get('spl') ?? ''
      previews.push(spl)
      const narrowed = /index=windows\b/.test(spl)
      const rows = narrowed
        ? [{ index: 'windows', user: 'bob', host: 'ws2', _raw: 'Failed password for bob' }]
        : [
            { index: 'auth', user: 'ada', host: 'ws1', _raw: 'Failed password for ada' },
            { index: 'windows', user: 'bob', host: 'ws2', _raw: 'Failed password for bob' },
          ]
      await route.fulfill(ok({ ok: '1', rows: JSON.stringify(rows), row_count: String(rows.length), capped: '0' }))
      return
    }
    if (path.includes('/admin/copilot_progress')) {
      await route.fulfill(ok({ events: '[]', done: '1' }))
      return
    }
    await route.fulfill(ok({}))
  }

  await page.route('**/splunkd/**', handle)
  return {
    previews,
    queries: () => queries,
  }
}

test.use({ locale: 'zh-CN' })

test('auto index is shown, a rerun really changes it, and the thread still has it after reload', async ({ page }, testInfo) => {
  const splunk = await installSplunk(page, { failQueries: 0 })
  await page.goto('/#/')

  await expect(page.getByRole('combobox', { name: '索引：自动' })).toBeVisible()
  const box = page.getByRole('textbox', { name: '向 Copilot 提问' })
  await box.fill(QUESTION)
  await box.press('Enter')

  await expect(page.getByText('索引 全部日志', { exact: true })).toBeVisible()
  await expect(page.getByText('自动选的索引')).toBeVisible()
  await expect(page.getByRole('cell', { name: 'ada', exact: true })).toBeVisible()
  expect(splunk.previews[0]).toContain('index=*')
  await page.screenshot({ path: `e2e/shots/chat-index-shown-${testInfo.project.name}.png` })

  await page.getByRole('button', { name: /windows/ }).click()
  await expect(page.getByText('索引 windows', { exact: true })).toBeVisible()
  await expect(page.getByText('自动选的索引')).toHaveCount(0)
  await expect(page.getByRole('cell', { name: 'bob', exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'ada', exact: true })).toHaveCount(0)
  expect(splunk.previews.at(-1)).toContain('index=windows')
  expect(splunk.previews.at(-1)).not.toContain('index=*')

  await page.getByRole('button', { name: '查看生成的查询' }).click()
  await expect(page.locator('code', { hasText: 'index=windows' })).toBeVisible()
  await page.screenshot({ path: `e2e/shots/chat-index-switched-${testInfo.project.name}.png` })

  await page.reload()
  await page.getByRole('button', { name: '会话：新会话' }).click()
  // 「全部」和「今天」各画一行，删除按钮的名字里也有这句话。只点「全部」里那一行。
  await page.getByLabel('全部').getByRole('button', { name: new RegExp(`^${QUESTION}`) }).click()
  await expect(page.getByText('索引 全部日志', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: '运行这条查询' })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'ada', exact: true })).toHaveCount(0)
  const before = splunk.previews.length
  await page.getByRole('button', { name: '运行这条查询' }).click()
  await expect(page.getByRole('cell', { name: 'ada', exact: true })).toBeVisible()
  expect(splunk.previews.length).toBe(before + 1)
  expect(splunk.previews.at(-1)).toContain('index=*')
})

test('a failed question keeps its wording, the error goes away on retry, and the search runs once', async ({ page }) => {
  const splunk = await installSplunk(page, { failQueries: 1 })
  await page.goto('/#/')

  const box = page.getByRole('textbox', { name: '向 Copilot 提问' })
  await box.fill(QUESTION)
  await box.press('Enter')

  await expect(page.getByText('模型暂时没有回应')).toBeVisible()
  await expect(page.getByLabel('我').getByText(QUESTION)).toHaveCount(1)
  expect(splunk.previews).toHaveLength(0)

  await page.getByRole('button', { name: '重试' }).click()
  await expect(page.getByText('模型暂时没有回应')).toHaveCount(0)
  await expect(page.getByLabel('我').getByText(QUESTION)).toHaveCount(1)
  await expect(page.getByRole('cell', { name: 'ada', exact: true })).toBeVisible()
  await expect(page.getByText('索引 全部日志', { exact: true })).toBeVisible()
  expect(splunk.queries()).toBe(2)
  expect(splunk.previews).toHaveLength(1)
})
