import { test, expect } from '@playwright/test'
import { strToU8, zipSync } from 'fflate'
import { fixture } from './doc-fixture.mjs'

function sampleDocx() {
  return Buffer.from(
    zipSync({
      '[Content_Types].xml':
        strToU8(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
        <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
        <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
      </Types>`),
      '_rels/.rels':
        strToU8(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
        <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
      </Relationships>`),
      'word/document.xml':
        strToU8(`<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
        <w:body><w:p><w:r><w:t>访客预览 Word 正文</w:t></w:r></w:p></w:body>
      </w:document>`),
    }),
  )
}

test('public preview renders supported files without login or counted downloads', async ({
  page,
  browser,
}) => {
  const api = '/api/v1'
  const login = await page.request.post(api + '/login', {
    data: { isAdmin: true, password: 'temporary-ui-test' },
  })
  await expect(login).toBeOK()
  const stats = async () => (await page.request.get(api + '/admin/stats')).json()
  const before = await stats()
  const visitor = await browser.newPage()
  const downloads = []
  visitor.on('download', (file) => downloads.push(file.suggestedFilename()))
  const folder = 'preview-' + crypto.randomUUID()
  const button = (name) => visitor.getByRole('button', { name, exact: true })
  const dialog = visitor.getByRole('dialog')
  async function share(name, data) {
    const path = folder + '/' + name
    await expect(await page.request.put(api + '/files', { params: { path }, data })).toBeOK()
    const created = await page.request.post(api + '/shares', { data: { path } })
    await expect(created).toBeOK()
    const { url, id } = await created.json()
    await visitor.goto(url)
    await expect(visitor.getByRole('heading')).toHaveText(name)
    await expect(button('下载文件')).toBeVisible()
    return new URL(api + '/shares/' + id + '/preview', url).href
  }

  try {
    await share('说明.TXT', Buffer.from('你好，访客！\n<b>原样显示</b>'))
    await button('预览').click()
    await expect(dialog.locator('pre')).toHaveText('你好，访客！\n<b>原样显示</b>')
    await button('关闭').click()
    await expect(dialog).toHaveCount(0)

    await share('简体中文.txt', Buffer.from([0xd6, 0xd0, 0xce, 0xc4]))
    await button('预览').click()
    await expect(dialog.locator('pre')).toHaveText('中文')

    await share('旧版文档.doc', fixture(0x200))
    await button('预览').click()
    await expect(dialog.locator('pre')).toHaveText('First 中文\n第二段')

    await share('报告.docx', sampleDocx())
    await button('预览').click()
    await expect(dialog.getByRole('article')).toContainText('访客预览 Word 正文')

    await page.setContent('<h1>EdgeStash</h1>')
    await share('示例.png', await page.screenshot({ clip: { x: 0, y: 0, width: 200, height: 80 } }))
    await button('预览').click()
    await expect(dialog.locator('img')).toHaveJSProperty('naturalWidth', 200)

    const pdf = await share('示例.pdf', await page.pdf())
    // Some headless shells lack a PDF viewer. Still verify the inline response.
    if (await visitor.evaluate(() => navigator.pdfViewerEnabled !== false)) {
      await button('预览').click()
      await expect(dialog.locator('iframe')).toHaveAttribute('src', new URL(pdf).pathname)
    }
    const inline = await visitor.request.get(pdf)
    await expect(inline).toBeOK()
    expect(inline.headers()['content-type']).toMatch(/^application\/pdf/)
    expect(inline.headers()['content-disposition']).toMatch(/^inline/)

    await share('资料.zip', Buffer.from(zipSync({ 'note.txt': strToU8('Example') })))
    await expect(button('预览')).toHaveCount(0)
    expect(downloads).toEqual([])
    expect((await stats()).downloads).toBe(before.downloads)
  } finally {
    await visitor.close()
  }
})
