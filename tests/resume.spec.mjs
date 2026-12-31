import { test, expect } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const button = (page, name) => page.getByRole('button', { name, exact: true })
const mb = 1024 * 1024
const content = Buffer.concat([Buffer.alloc(8 * mb, 11), Buffer.alloc(8 * mb, 22), Buffer.alloc(mb, 33)])
const parts = '**/api/v1/uploads?*'
const ranges = '**/api/v1/**/download'
async function login(page) {
  await page.goto('/')
  await page.locator('input[type=password]').fill('temporary-ui-test')
  await button(page, '登录').click()
  await expect(page.getByRole('heading', { name: '全部文件' })).toBeVisible()
}

async function choose(page, buffer, name) {
  const picker = page.waitForEvent('filechooser')
  await button(page, '选择原文件').click()
  await (await picker).setFiles({ name, buffer, mimeType: 'application/octet-stream' })
}

// Hold two network requests until cancelled. The short third part must finish
// before either of the first two, which also proves within-file concurrency.
async function intercept(page, pattern, method, part) {
  const calls = []
  let ready = false
  const pending = []
  await page.route(pattern, async (route) => {
    const req = route.request()
    if (req.method() !== method) return route.continue()
    const index = part(req)
    calls.push(index)
    if (!ready && index !== 3) {
      pending.push(route)
      return
    }
    return route.continue()
  })
  return {
    calls,
    release: async () => {
      ready = true
      await Promise.all(pending.map((route) => route.abort().catch(() => {})))
    },
  }
}

async function pauseAndReload(page, gate) {
  await expect.poll(() => [...gate.calls].sort()).toEqual([1, 2, 3])
  await expect(page.locator('.job progress')).toHaveAttribute('value', '5')
  // Network progress precedes the IDB commit. Wait for the durable record.
  await expect
    .poll(() =>
      page.evaluate(
        () =>
          new Promise((resolve) => {
            const req = indexedDB.open('edgestash-queue')
            req.onsuccess = () => {
              const rows = req.result.transaction('tasks').objectStore('tasks').getAll()
              rows.onsuccess = () =>
                resolve(
                  rows.result.some((row) => {
                    const session = row.source.state.session
                    return !!(session?.parts?.[3] || session?.loaded === 1048576)
                  }),
                )
              req.result.close()
            }
          }),
      ),
    )
    .toBe(true)
  await button(page, '暂停').click()
  await expect(page.locator('.job.paused progress')).toHaveAttribute('value', '5')
  await gate.release()
  await page.reload()
  await expect(page.locator('.job.paused progress')).toHaveAttribute('value', '5')
}

test('parallel upload, reload, reject a different file, resume and verify a protected parallel download', async ({
  page,
  browser,
}) => {
  test.setTimeout(90000)
  const errors = []
  page.on('pageerror', (e) => errors.push(e.message))
  await login(page)
  await button(page, '传输设置').click()
  for (const direction of ['上传', '下载']) {
    await button(page.getByRole('group', { name: direction + '并发数' }), '4 路').click()
  }
  if (await button(page, '保存设置').isEnabled()) await button(page, '保存设置').click()
  await expect(button(page, '保存设置')).toBeDisabled()
  await page.reload()
  await expect(page.locator('.setting-row [aria-pressed=true]')).toHaveText(['4 路', '4 路'])
  if (process.env.EDGE_SCREENSHOTS)
    await page.screenshot({ path: 'test-results/settings.png', animations: 'disabled' })
  await button(page, '全部文件').click()
  const name = '续传测试-' + Date.now() + '.bin'
  const upload = await intercept(page, parts, 'PUT', (req) =>
    Number(new URL(req.url()).searchParams.get('partNumber')),
  )
  await page
    .locator('input[type=file]')
    .setInputFiles({ name, buffer: content, mimeType: 'application/octet-stream' })
  await pauseAndReload(page, upload)
  const wrong = Buffer.from(content)
  wrong[wrong.length - 1] = 0
  await choose(page, wrong, name)
  await expect(page.locator('.job.error')).toContainText('不一致')
  expect(upload.calls.length).toBe(3)
  await choose(page, content, name)
  await expect(page.locator('.job.done')).toContainText(name, { timeout: 15000 })
  expect(upload.calls.sort()).toEqual([1, 1, 2, 2, 3])
  const response = await page.request.post('/api/v1/shares', {
    data: { path: name, password: 'private-guest' },
  })
  expect(response.status()).toBe(201)
  const { url } = await response.json()
  const visitor = await browser.newPage({ viewport: { width: 375, height: 812 } })
  visitor.on('pageerror', (e) => errors.push(e.message))
  const download = await intercept(
    visitor,
    ranges,
    'GET',
    (req) => 1 + Number(req.headers().range.match(/bytes=(\d+)-/)[1]) / (8 * mb),
  )
  await visitor.goto(url)
  await visitor.locator('input[name=password]').fill('private-guest')
  await button(visitor, '下载文件').click()
  await pauseAndReload(visitor, download)
  await expect(visitor.locator('input[name=password]')).toHaveValue('')
  if (process.env.EDGE_SCREENSHOTS)
    await visitor.screenshot({ path: 'test-results/paused-mobile.png', animations: 'disabled' })
  await visitor.locator('input[name=password]').fill('private-guest')
  const finished = visitor.waitForEvent('download')
  await button(visitor, '继续下载').click()
  expect((await readFile(await (await finished).path())).equals(content)).toBe(true)
  await expect(visitor.locator('.job.done')).toHaveCount(1)
  expect(download.calls.sort()).toEqual([1, 1, 2, 2, 3])
  expect(await visitor.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375)
  await visitor.close()
  await page.reload()
  await expect(page.getByRole('heading', { name: '全部文件' })).toBeVisible()
  await expect(page.locator('.job')).toHaveCount(0)
  expect(errors).toEqual([])
})

test('network loss resumes a private download, one temporary failure retries just its range', async ({
  page,
  context,
}) => {
  await login(page)
  const name = '网络恢复-' + Date.now() + '.bin'
  const path = '/api/v1/files?path=' + encodeURIComponent(name)
  expect((await page.request.put(path, { data: content })).status()).toBe(201)
  await page.request.put('/api/v1/admin/transfer-settings', { data: { upload: 4, download: 4 } })
  await page.reload()
  const row = page.locator('.entry').filter({ hasText: name })
  const calls = [0, 0, 0]
  const pending = []
  let online = false
  await page.route('**/api/v1/download?*', (route) => {
    const req = route.request()
    if (req.method() !== 'GET') return route.continue()
    const i = Number(req.headers().range.match(/bytes=(\d+)-/)[1]) / (8 * mb)
    calls[i]++
    if (!online && i < 2) {
      pending.push(route)
      return
    }
    if (online && i === 1 && calls[i] === 2) return route.fulfill({ status: 503, body: '{}' })
    return route.continue()
  })
  await button(row, '下载').click()
  await expect(page.locator('.job-speed')).toContainText('剩余约')
  await context.setOffline(true)
  await expect(page.locator('.job.paused')).toContainText('等待联网')
  await expect(page.locator('.job.paused progress')).toHaveAttribute('value', '5')
  online = true
  await Promise.all(pending.map((route) => route.abort().catch(() => {})))
  const finished = page.waitForEvent('download')
  await context.setOffline(false)
  expect((await readFile(await (await finished).path())).equals(content)).toBe(true)
  await expect(page.locator('.job.done')).toHaveCount(1)
  expect(calls).toEqual([2, 3, 1])
})

test('cancelling a paused upload drops its remote session and local checkpoint', async ({ page }) => {
  await login(page)
  const name = '取消测试-' + Date.now() + '.bin'
  const upload = await intercept(page, parts, 'PUT', (req) =>
    Number(new URL(req.url()).searchParams.get('partNumber')),
  )
  await page
    .locator('input[type=file]')
    .setInputFiles({ name, buffer: content, mimeType: 'application/octet-stream' })
  await pauseAndReload(page, upload)
  const cleanup = page.waitForResponse(
    (r) => r.request().method() === 'DELETE' && r.url().includes('/uploads?'),
  )
  await button(page, '取消').click()
  expect((await cleanup).status()).toBe(200)
  await expect(page.locator('.job.cancelled')).toContainText('已取消')
  await page.reload()
  await expect(page.getByRole('heading', { name: '全部文件' })).toBeVisible()
  await expect(page.locator('.job')).toHaveCount(0)
})
