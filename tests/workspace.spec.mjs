import { test, expect } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const button = (page, name) => page.getByRole('button', { name, exact: true })
async function login(page) {
  await page.goto('/')
  // Regression for the legacy login form's hidden email field.
  await button(page, '授权用户').click()
  await page.getByPlaceholder('请输入邮箱').fill('invalid')
  await button(page, '管理员').click()
  await page.locator('input[type=password]').fill('temporary-ui-test')
  await button(page, '登录').click()
  await expect(page.getByRole('heading', { name: '全部文件' })).toBeVisible()
}
async function snapshot(page, name) {
  if (process.env.EDGE_SCREENSHOTS) {
    await page.waitForTimeout(450)
    await page.screenshot({ path: 'test-results/' + name + '.png' })
  }
}

test('private drive, multipart transfer, preview, protected share and raw link', async ({
  page,
  browser,
}) => {
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  await login(page)
  const folder = '项目文档 ' + Date.now()
  await button(page, '新建文件夹').click()
  await page.getByPlaceholder('请输入名称').fill(folder)
  await button(page, '创建').click()
  await button(page, folder).click()
  await expect(page.locator('.breadcrumbs')).toContainText(folder)
  const content = Buffer.from('# 设计说明\n\n欢迎使用 EdgeStash')
  const name = '设计说明 #1.md'
  const files = [
    { name, mimeType: 'text/markdown', buffer: content },
    { name: '项目资料.zip', mimeType: 'application/zip', buffer: Buffer.alloc(17 * 1024 * 1024, 43) },
    { name: '数据.json', mimeType: 'application/json', buffer: Buffer.from('{"id":42}') },
  ]
  // Use actual browser traffic shaping to observe intermediate values, not
  // only the finished state of a fast transfer on loopback.
  const cdp = await page.context().newCDPSession(page)
  const shape = async (up, down) =>
    cdp.send('Network.emulateNetworkConditions', {
      offline: false,
      latency: 0,
      uploadThroughput: up,
      downloadThroughput: down,
    })
  await cdp.send('Network.enable')
  await shape(5 * 1024 * 1024, -1)
  await page.locator('input[type=file]').setInputFiles(files)
  const progress = page.locator('.job').filter({ hasText: '项目资料.zip' }).locator('progress')
  await expect(progress).toHaveAttribute('value', /^[1-9][0-9]?$/)
  await snapshot(page, 'progress')
  await expect(page.locator('.job.done')).toHaveCount(3, { timeout: 25000 })
  await expect(page.locator('.job progress[value="100"]')).toHaveCount(3)
  await expect(page.locator('.entry')).toHaveCount(3)
  await snapshot(page, 'upload')
  await button(page, '清除已结束记录').click()
  await shape(-1, 5 * 1024 * 1024)
  const largeDownload = page.waitForEvent('download')
  await button(page.locator('.entry').filter({ hasText: '项目资料.zip' }), '下载').click()
  await expect(progress).toHaveAttribute('value', /^[1-9][0-9]?$/)
  await snapshot(page, 'download')
  expect((await readFile(await (await largeDownload).path())).equals(files[1].buffer)).toBe(true)
  await button(page, '清除已结束记录').click()
  await cdp.detach()
  await button(page, name).click()
  await expect(page.getByRole('article')).toContainText('欢迎使用 EdgeStash')
  await button(page.locator('dialog'), '分享').click()
  await page.locator('dialog input[name=password]').fill('visitor')
  await button(page, '创建').click()
  const shared = await page.locator('textarea').inputValue()
  await button(page, '关闭').click()
  const visitor = await browser.newPage({ viewport: { width: 390, height: 844 } })
  await visitor.goto(shared)
  await expect(visitor.getByRole('heading')).toHaveText(name)
  await visitor.locator('input[name=password]').fill('wrong')
  await button(visitor, '预览').click()
  await expect(visitor.getByRole('alert')).toHaveText('分享密码错误')
  await expect(visitor.getByRole('dialog')).toHaveCount(0)
  await button(visitor, '下载文件').click()
  await expect(visitor.getByText('分享密码错误')).toBeVisible()
  await visitor.locator('input[name=password]').fill('visitor')
  await button(visitor, '预览').click()
  await expect(visitor.locator('dialog article')).toContainText('欢迎使用 EdgeStash')
  await expect(visitor.locator('dialog h1')).toHaveText('设计说明')
  const [download] = await Promise.all([
    visitor.waitForEvent('download'),
    button(visitor.locator('dialog'), '下载文件').click(),
  ])
  expect(await readFile(await download.path())).toEqual(content)
  await expect(visitor.locator('progress')).toHaveAttribute('value', '100')
  await visitor.close()
  const row = page.locator('.entry').filter({ hasText: name })
  await button(row, '获取直链').click()
  await button(page, '创建').click()
  const direct = await page.locator('textarea').inputValue()
  const response = await fetch(direct)
  expect(Buffer.from(await response.arrayBuffer())).toEqual(content)
  await button(page, '关闭').click()
  await button(page, '网格视图').click()
  await expect(page.locator('.grid .entry')).toHaveCount(3)
  await page.setViewportSize({ width: 375, height: 800 })
  await snapshot(page, 'grid')
  await button(page, '列表视图').click()
  await button(page, '更多操作 ' + name).click()
  await button(page, '重命名').click()
  await page.locator('dialog input').fill('说明.md')
  await button(page, '保存').click()
  await expect(button(page, '说明.md')).toBeVisible()
  await button(page, '打开导航').click()
  await button(page, '分享管理').click()
  await expect(page.locator('table')).toContainText('密码分享')
  await snapshot(page, 'shares')
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(375)
  expect(errors).toEqual([])
})

test('create scoped agent key and revoke access', async ({ page }) => {
  await login(page)
  await button(page, 'API 密钥').click()
  const schema = await (await page.request.get('/openapi.json')).json()
  expect(schema.servers[0].url).toBe('/api/v1')
  expect(schema.paths['/files'].delete.operationId).toBe('deleteItem')
  await button(page, '创建密钥').click()
  const name = '资料整理助手 ' + Date.now()
  await page.locator('dialog input[name=name]').fill(name)
  await expect(page.locator('input[value=delete]')).not.toBeChecked()
  await page.locator('input[value=share]').check()
  await snapshot(page, 'key')
  await button(page.locator('dialog'), '创建密钥').click()
  const key = await page.locator('textarea').inputValue()
  const info = async () =>
    (await page.request.get('/api/v1/session', { headers: { Authorization: 'Bearer ' + key } })).json()
  expect((await info()).scopes).toEqual(['read', 'write', 'share'])
  await button(page, '关闭').click()
  await expect(page.getByRole('row').filter({ hasText: name })).toBeVisible()
  await snapshot(page, 'agent-skill')
  await button(page, '如何配置').click()
  await expect(page.getByText('EDGESTASH_KEY', { exact: true })).toBeVisible()
  await snapshot(page, 'agent-setup')
  await page.setViewportSize({ width: 375, height: 812 })
  await snapshot(page, 'agent-mobile')
  await button(page, '如何配置').click()
  await expect(page.getByText('EDGESTASH_KEY', { exact: true })).toBeHidden()
  for (const width of [320, 390, 768, 1320]) {
    await page.setViewportSize({ width, height: 820 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
  }
  await button(page.locator('tr').filter({ hasText: name }), '撤销').click()
  await button(page, '确认撤销').click()
  await expect(page.getByText(name)).toHaveCount(0)
  expect((await info()).role).toBe(null)
})

test('Agent Skill download matches the bundled ZIP and both public URLs target it', async ({ page }) => {
  await login(page)
  await button(page, 'API 密钥').click()
  const link = (name) => page.getByRole('link', { name, exact: true })
  const github = 'https://raw.githubusercontent.com/hhy-2021/EdgeStash/main/public/edgestash-skill.zip'
  await expect(link('从 GitHub 下载 Agent Skill')).toHaveAttribute('href', github)
  await expect(link('从国内镜像下载 Agent Skill')).toHaveAttribute(
    'href',
    'https://gh-proxy.org/' + github,
  )
  const [download] = await Promise.all([page.waitForEvent('download'), link('下载 Agent Skill').click()])
  expect(download.suggestedFilename()).toBe('edgestash-skill.zip')
  expect(await readFile(await download.path())).toEqual(await readFile('public/edgestash-skill.zip'))
  await button(page, '用户管理').click()
  await expect(link('下载 Agent Skill')).toHaveCount(0)
})
