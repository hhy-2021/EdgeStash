import { test, expect } from '@playwright/test'
import { createHash } from 'node:crypto'
import { open, unlink } from 'node:fs/promises'
import { createReadStream } from 'node:fs'
import { basename } from 'node:path'

// Opt in for the real disk and network exercise. The default suite stays light.
if (process.env.EDGE_LARGE_TEST)
  test('256 MiB using parallel R2 uploads and OPFS download', async ({ page }, testInfo) => {
    test.setTimeout(180000)
    const file = testInfo.outputPath('大文件-' + Date.now() + '.bin')
    const src = await open(file, 'w')
    const expected = createHash('sha256')
    for (let i = 0; i < 256; i++) {
      const data = Buffer.alloc(1024 * 1024, i)
      expected.update(data)
      await src.writeFile(data)
    }
    await src.close()
    // Avoid a native picker in headless Chrome. Exercise the OPFS path instead.
    await page.addInitScript(() =>
      Object.defineProperty(window, 'showSaveFilePicker', { value: undefined }),
    )
    await page.goto('/')
    await page.locator('input[type=password]').fill('temporary-ui-test')
    await page.getByRole('button', { name: '登录', exact: true }).click()
    await expect(page.locator('.files')).toBeVisible()
    const track = { PUT: { count: 0, active: 0, peak: 0 }, GET: { count: 0, active: 0, peak: 0 } }
    const requestKind = (req) =>
      req.method() === 'PUT' && req.url().includes('/uploads?')
        ? 'PUT'
        : req.method() === 'GET' && req.url().includes('/download?') && req.headers().range
          ? 'GET'
          : null
    page.on('request', (req) => {
      const stats = track[requestKind(req)]
      if (stats) {
        stats.count++
        stats.peak = Math.max(stats.peak, ++stats.active)
      }
    })
    page.on('requestfinished', (req) => {
      const stats = track[requestKind(req)]
      if (stats) stats.active--
    })
    const path = '/api/v1/files?path=' + encodeURIComponent(basename(file))
    try {
      await page.locator('input[type=file]').setInputFiles(file)
      await expect(page.locator('.job.done')).toHaveCount(1, { timeout: 90000 })
      const row = page.locator('.entry').filter({ hasText: basename(file) })
      const download = page.waitForEvent('download', { timeout: 85000 })
      await row.getByRole('button', { name: '下载', exact: true }).click()
      const actual = createHash('sha256')
      for await (const block of createReadStream(await (await download).path())) actual.update(block)
      expect(actual.digest('hex')).toBe(expected.digest('hex'))
      console.log('256 MiB SHA-256 matched', track)
      for (const stats of Object.values(track)) {
        expect(stats.count).toBe(32)
        expect(stats.peak).toBeGreaterThan(1)
      }
    } finally {
      await unlink(file)
      await page.request.delete(path + '&kind=file')
    }
  })
