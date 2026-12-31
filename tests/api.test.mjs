import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { password, start } from './start.mjs'
import { storage } from './storage.mjs'

const credentials = { email: 'legacy@example.test', password: '原用户密码1234' }
const legacyPath = '原目录/说明书.txt'
const legacyShare = 'A12oldLink34'
const sha256 = (value) => createHash('sha256').update(value).digest('hex')

async function seed(mf) {
  const kv = await mf.getKVNamespace('KV_STORE')
  const bucket = await mf.getR2Bucket('R2_BUCKET')
  const file = await bucket.put(legacyPath, 'old')
  const createdAt = file.uploaded.getTime()
  await kv.put(
    'user:' + credentials.email,
    JSON.stringify({
      email: credentials.email,
      passwordHash: sha256(credentials.password),
      createdAt,
    }),
  )
  await kv.put(
    'share:' + legacyShare,
    JSON.stringify({
      shareId: legacyShare,
      filePath: legacyPath,
      fileSize: file.size,
      passwordHash: sha256('1234'),
      expiresAt: null,
      viewCount: 12,
      downloadCount: 3,
      createdAt,
    }),
  )
  await kv.put('stats:totalViews', '15')
  await kv.put('stats:totalDownloads', '6')
  return bucket
}

test('cold share access imports multiple KV pages once and honors legacy expiry', async (t) => {
  const mf = await start()
  t.after(() => mf.dispose())
  const { origin } = await mf.ready
  const kv = await mf.getKVNamespace('KV_STORE')
  const folder = 'test/'
  for (let offset = 0; offset < 102; offset += 12) {
    await Promise.all(
      Array.from({ length: Math.min(12, 102 - offset) }, (_, i) => {
        const id = 'link' + String(offset + i).padStart(8, '0')
        return kv.put(
          'share:' + id,
          JSON.stringify({
            filePath: folder + id + '.txt',
            createdAt: Date.now() - 50000,
            fileSize: 15,
            expiresAt: offset + i === 0 ? Date.now() - 1000 : null,
          }),
        )
      }),
    )
  }
  const base = origin + '/api/v1/'
  const last = base + 'shares/link00000101'
  assert.equal((await (await fetch(last)).json()).name, 'link00000101.txt')
  assert.equal((await fetch(base + 'shares/link00000000')).status, 410)
  assert.equal((await fetch(base + 'shares/link00000000/preview')).status, 410)
  assert.equal((await fetch(origin + '/d/link00000101')).status, 404)
  const login = await fetch(base + 'login', {
    method: 'POST',
    body: JSON.stringify({ isAdmin: true, password }),
    headers: { 'Content-Type': 'application/json' },
  })
  const headers = { Cookie: login.headers.get('Set-Cookie').split(';')[0] }
  assert.deepEqual(await (await fetch(base + 'admin/stats', { headers })).json(), {
    links: 102,
    views: 1,
    downloads: 0,
  })
  const page = await (await fetch(base + 'admin/links?offset=100', { headers })).json()
  assert.equal(page.items.length, 2)
  assert.equal(page.more, false)
  assert.equal(
    (await fetch(base + 'admin/links?id=link00000101', { method: 'DELETE', headers })).status,
    200,
  )
  assert.ok(await kv.get('share:link00000101'))
  assert.equal((await fetch(last)).status, 404)
})

test('EdgeStash Worker with local R2, KV and SQLite Durable Object', async (t) => {
  const mf = await start()
  t.after(() => mf.dispose())
  const { origin } = await mf.ready
  const base = origin + '/api/v1'
  const bucket = await seed(mf)

  function client(auth = {}) {
    return async (method, route, status = 200, body, extra = {}) => {
      const headers = { ...auth, ...extra }
      if (body && typeof body === 'object') {
        headers['Content-Type'] = 'application/json'
        body = JSON.stringify(body)
      }
      const target = route.startsWith('/') ? origin + route : base + '/' + route
      const res = await fetch(target, { method, headers, body, redirect: 'error' })
      const text = await res.text()
      assert.equal(res.status, status, `${method} ${route} -> ${res.status} ${text.slice(0, 160)}`)
      const data =
        text && res.headers.get('content-type')?.includes('application/json') ? JSON.parse(text) : text
      return { data, headers: res.headers }
    }
  }
  const guest = client()
  async function login(body, role) {
    const { data, headers } = await guest('POST', 'login', 200, body)
    assert.equal(data.role, role)
    const cookie = headers.get('set-cookie')
    assert.match(cookie, /^edge_session=.+;.*HttpOnly.*SameSite=Lax/)
    return cookie.split(';')[0]
  }
  const cookie = await login({ isAdmin: true, email: 'leftover@example.test', password }, 'admin')
  const admin = client({ Cookie: cookie })
  const stats = async () => (await admin('GET', 'admin/stats')).data

  await t.test('only administrators can persist valid transfer defaults', async () => {
    const route = 'admin/transfer-settings'
    const value = { upload: 4, download: 8 }
    assert.deepEqual((await guest('GET', 'transfer-settings')).data, {
      upload: 'auto',
      download: 'auto',
    })
    await guest('PUT', route, 401, value)
    await admin('PUT', route, 400, { upload: 2, download: 'auto' })
    await admin('PUT', route, 400, { upload: '1', download: 8 })
    await admin('PUT', route, 400, { download: 4 })
    await admin('PUT', route, 200, { ...value, extra: true })
    assert.deepEqual((await guest('GET', 'transfer-settings')).data, value)
  })

  await t.test(
    'anonymous access, invalid credentials and cross-origin writes are rejected',
    async () => {
      assert.equal((await guest('GET', 'session')).data.role, null)
      await guest('GET', 'files', 401)
      await guest('GET', 'admin/users', 401)
      await guest('POST', 'login', 401, { isAdmin: true, password: 'incorrect' })
      await admin('GET', 'files', 401, undefined, { Authorization: 'Bearer invalid' })
      await admin('POST', 'folders', 403, { path: 'bad' }, { Origin: 'https://unrelated.invalid' })
      assert.equal((await admin('GET', 'session')).data.role, 'admin')
    },
  )

  await t.test('legacy links and aggregate counters survive migration exactly once', async () => {
    assert.deepEqual(await stats(), { links: 1, views: 15, downloads: 6 })
    const link = 'shares/' + legacyShare
    const { data } = await guest('GET', link)
    assert.equal(data.name, '说明书.txt')
    assert.equal(data.protected, true)
    assert.ok(!('hash' in data))
    await guest('GET', link + '/download', 403)
    await guest('POST', link + '/download', 403, { password: 'bad' })
    assert.equal((await guest('POST', link + '/download', 200, { password: '1234' })).data, 'old')
    const [record] = (await admin('GET', 'admin/links')).data.items
    assert.equal(record.views, 13)
    assert.equal(record.downloads, 4)
    assert.deepEqual(await stats(), { links: 1, views: 16, downloads: 7 })
  })

  await t.test('legacy password upgrade, user permissions and session revocation', async () => {
    const user = client({ Cookie: await login(credentials, 'user') })
    const second = client({ Cookie: await login(credentials, 'user') })
    assert.equal((await user('GET', 'session')).data.email, credentials.email)
    assert.equal((await user('GET', 'preview?path=' + encodeURIComponent(legacyPath))).data, 'old')
    await user('GET', 'admin/stats', 403)
    await user('PUT', 'admin/transfer-settings', 403, { upload: 1, download: 1 })
    await user('POST', 'admin/agents', 403, { name: 'forbidden', scopes: ['write'] })
    const revoke = 'admin/users?id=' + encodeURIComponent(credentials.email)
    await admin('DELETE', revoke)
    await user('GET', 'files', 401)
    await guest('POST', 'login', 401, credentials)
    await admin('POST', 'admin/users', 201, credentials)
    await second('GET', 'files', 401)
    await login(credentials, 'user')
    await admin('DELETE', revoke)
  })

  await t.test('agent permissions are explicit and revocation takes effect immediately', async () => {
    const path = 'agent.txt'
    await admin('POST', 'admin/agents', 400, { name: 'bad', scopes: ['admin'] })
    const { data: issued } = await admin('POST', 'admin/agents', 201, {
      name: 'upload',
      scopes: ['write', 'share'],
    })
    assert.match(issued.key, /^es_[a-f0-9]{64}$/)
    const [listed] = (await admin('GET', 'admin/agents')).data.items
    assert.equal(listed.id, issued.id)
    assert.ok(!('hash' in listed || 'key' in listed))
    const agent = client({ Authorization: 'Bearer ' + issued.key })
    await agent('PUT', 'files?path=' + path, 201, 'agent content')
    await agent('GET', 'download?path=' + path, 403)
    await agent('DELETE', 'files?path=' + path + '&kind=file', 403)
    await agent('PATCH', 'files', 403, { path, kind: 'file', to: 'other.txt' })
    await agent('POST', 'direct', 403, { path })
    await agent('GET', 'admin/stats', 403)
    const { data: share } = await agent('POST', 'shares', 201, {
      path,
      password: 'lock',
      expiresIn: '1h',
    })
    assert.equal(share.url, origin + '/s/' + share.id)
    const endpoint = 'shares/' + share.id + '/download'
    await guest('POST', endpoint, 403, { password: 'wrong' })
    assert.equal((await guest('POST', endpoint, 200, { password: 'lock' })).data, 'agent content')
    await admin('DELETE', 'admin/agents?id=' + issued.id)
    await agent('POST', 'shares', 401, { path })
    const { data: reader } = await admin('POST', 'admin/agents', 201, {
      name: 'manage',
      scopes: ['read', 'delete', 'direct'],
    })
    const manager = client({ Authorization: 'Bearer ' + reader.key })
    assert.equal((await manager('GET', 'download?path=' + path)).data, 'agent content')
    const { data: direct } = await manager('POST', 'direct', 201, { path })
    assert.equal(direct.url, origin + '/d/' + direct.id)
    assert.equal((await guest('GET', '/d/' + direct.id)).data, 'agent content')
    await admin('DELETE', 'admin/links?id=' + direct.id)
    await guest('GET', '/d/' + direct.id, 404)
    await manager('DELETE', 'files?path=' + path + '&kind=file')
  })

  await t.test('preview grants are limited to one share and never count as downloads', async () => {
    const path = 'private.txt'
    await admin('PUT', 'files?path=' + path, 201, '0123456789')
    const issue = async () =>
      (await admin('POST', 'shares', 201, { path, password: 'share-password' })).data.id
    const id = await issue()
    const other = await issue()
    const url = 'shares/' + id + '/preview'
    const before = await stats()
    await guest('GET', url, 403)
    await guest('HEAD', url, 403)
    await guest('POST', url, 403, { password: 'wrong' })
    const { headers } = await guest('POST', url, 200, { password: 'share-password' })
    const grant = headers.get('Set-Cookie')
    assert.match(grant, /HttpOnly/)
    assert.ok(grant.includes('Path=/api/v1/' + url + ';'))
    assert.ok(!grant.includes('share-password'))
    const authorized = client({ Cookie: grant.split(';')[0] })
    await authorized('GET', 'shares/' + other + '/preview', 403)
    await authorized('GET', 'shares/' + id + '/download', 403)
    await authorized('GET', 'preview?path=' + path, 401)
    await authorized('HEAD', url)
    const file = await authorized('GET', url)
    assert.equal(file.data, '0123456789')
    assert.match(file.headers.get('content-disposition'), /^inline/)
    assert.equal((await authorized('GET', url, 206, undefined, { Range: 'bytes=0-2' })).data, '012')
    assert.deepEqual(await stats(), before)
    await admin('DELETE', 'admin/links?id=' + id)
    await authorized('GET', url, 404)
    await admin('DELETE', 'admin/links?id=' + other)
    await admin('DELETE', 'files?path=' + path + '&kind=file')
  })

  await t.test('parallel share views and downloads are counted once per request', async () => {
    const before = await stats()
    const {
      data: { id },
    } = await admin('POST', 'shares', 201, { path: legacyPath, expiresIn: 'permanent' })
    const route = 'shares/' + id
    const count = 12
    await Promise.all(
      Array.from({ length: count }, async () => {
        await guest('GET', route)
        assert.equal((await guest('GET', route + '/download')).data, 'old')
      }),
    )
    const link = (await admin('GET', 'admin/links')).data.items.find((l) => l.id === id)
    assert.equal(link.views, count)
    assert.equal(link.downloads, count)
    assert.deepEqual(await stats(), {
      links: before.links + 1,
      views: before.views + count,
      downloads: before.downloads + count,
    })
    await admin('DELETE', 'admin/links?id=' + id)
    await guest('GET', route, 404)
    await guest('GET', route + '/download', 404)
  })

  await t.test(
    'direct URLs stream bytes, and no link exposes a replacement at the same path',
    async () => {
      const path = legacyPath
      await admin('POST', 'direct', 400, { path, password: 'not-allowed' })
      const { data: direct } = await admin('POST', 'direct', 201, { path, expiresIn: '1d' })
      const { data: share } = await admin('POST', 'shares', 201, { path })
      const route = '/d/' + direct.id
      const { headers } = await guest('HEAD', route)
      assert.equal(headers.get('content-length'), '3')
      assert.match(headers.get('content-disposition'), /^inline/)
      assert.equal((await guest('GET', route, 206, undefined, { Range: 'bytes=1-2' })).data, 'ld')
      await bucket.put(path, 'new')
      await guest('GET', route, 410)
      await guest('GET', 'shares/' + share.id + '/download', 410)
      await guest('GET', 'shares/' + share.id + '/preview', 410)
      await guest('POST', 'shares/' + legacyShare + '/download', 410, { password: '1234' })
      assert.equal((await admin('GET', 'download?path=' + encodeURIComponent(path))).data, 'new')
    },
  )

  await t.test('file operations, range requests and multipart uploads', () => storage(base, cookie))
  await t.test('logout invalidates even a saved cookie', async () => {
    const { headers } = await admin('POST', 'logout')
    assert.match(headers.get('set-cookie'), /Max-Age=0/)
    await admin('GET', 'files', 401)
  })
})
