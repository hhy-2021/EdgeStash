import assert from 'node:assert/strict'
import test from 'node:test'
import { password, start } from './start.mjs'

test('version-pinned downloads with a simulated HTTPS Worker and Cache API', async (t) => {
  const mf = await start()
  t.after(() => mf.dispose())
  const bucket = await mf.getR2Bucket('R2_BUCKET')
  const origin = 'https://drive.example.test'
  const api = origin + '/api/v1/'
  const call = (url, headers = {}, method = 'GET') => mf.dispatchFetch(url, { headers, method })
  const post = (url, body, headers = {}) =>
    mf.dispatchFetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    })
  const login = await post(api + 'login', { isAdmin: true, password })
  const admin = { Cookie: login.headers.get('Set-Cookie').split(';')[0] }
  const issue = async (path, password, kind = 'shares') =>
    (await (await post(api + kind, { path, password }, admin)).json()).id
  const download = (id) => api + 'shares/' + id + '/download'
  const revoke = (id) => call(api + 'admin/links?id=' + id, admin, 'DELETE')
  const count = async (id) => {
    const { items } = await (await call(api + 'admin/links', admin)).json()
    return items.find((item) => item.id === id).downloads
  }
  async function expectHit(url, headers, expected) {
    // Cache writes complete asynchronously in waitUntil().
    for (let attempt = 0; attempt < 20; attempt++) {
      const response = await call(url, headers)
      assert.equal(await response.text(), expected)
      if (response.headers.get('X-Edge-Cache') === 'HIT') return response
      await new Promise((resolve) => setTimeout(resolve, 10))
    }
    assert.fail('No Cache API hit')
  }

  await t.test(
    'pinned chunks validate actual R2 ranges, including EOF and replaced objects',
    async () => {
      const path = 'pinned.txt'
      const { version } = await bucket.put(path, 'abcdef')
      const url = api + 'download?path=' + path
      const part = (Range, extra = {}) =>
        call(url, { ...admin, Range, 'X-Edge-Version': version, ...extra })
      const chunk = await part('bytes=1-3')
      assert.equal(chunk.status, 206)
      assert.equal(chunk.headers.get('Content-Range'), 'bytes 1-3/6')
      assert.equal(await chunk.text(), 'bcd')
      const clipped = await part('bytes=4-10')
      assert.equal(clipped.headers.get('Content-Range'), 'bytes 4-5/6')
      assert.equal(await clipped.text(), 'ef')
      for (const range of ['bytes=9-10', 'bytes=3-2', 'bytes=0-1,3-4']) {
        const invalid = await part(range)
        assert.equal(invalid.status, 416)
        assert.equal(invalid.headers.get('Content-Range'), 'bytes */6')
        assert.equal(await invalid.text(), '')
      }
      const whole = await part('bytes=1-3', { 'If-Range': '"stale"' })
      assert.equal(whole.status, 200)
      assert.equal(await whole.text(), 'abcdef')
      const shared = download(await issue(path))
      await bucket.put(path, 'xy')
      assert.equal((await part('bytes=0-1')).status, 412)
      assert.equal((await part('bytes=4-5')).status, 412)
      assert.equal((await call(shared, { Range: 'bytes=0-1', 'X-Edge-Version': version })).status, 410)
    },
  )

  await t.test('hot links check the current R2 version and revocation even on hits', async () => {
    const path = 'shared.txt'
    const { version } = await bucket.put(path, 'hello')
    const id = await issue(path)
    const url = download(id)
    for (const expected of [null, null, 'MISS']) {
      const response = await call(url, admin)
      assert.equal(await response.text(), 'hello')
      assert.equal(response.headers.get('X-Edge-Cache'), expected)
    }
    const hit = await expectHit(url, {}, 'hello')
    assert.equal(hit.status, 200)
    assert.equal(hit.headers.get('X-Edge-Version'), version)
    assert.match(hit.headers.get('Cache-Control'), /private, no-store/)
    assert.equal(hit.headers.has('Set-Cookie'), false)
    assert.equal((await call(url, { 'X-Edge-Version': 'stale' })).status, 412)
    assert.equal((await call(url.replace('download', 'preview'))).headers.has('X-Edge-Cache'), false)
    assert.equal(
      (await call(url.replace('drive.example.test', 'drive.workers.dev'))).headers.has('X-Edge-Cache'),
      false,
    )
    const privateUrl = api + 'download?path=' + path
    const head = await call(privateUrl, admin, 'HEAD')
    assert.equal(head.headers.get('X-Edge-Version'), version)
    assert.equal((await call(privateUrl, admin)).headers.has('X-Edge-Cache'), false)
    await bucket.put(path, 'hello') // identical ETag but a new R2 version
    for (const method of ['GET', 'HEAD']) {
      assert.equal((await call(privateUrl, { ...admin, 'X-Edge-Version': version }, method)).status, 412)
    }
    assert.equal((await call(url)).status, 410)
    await bucket.delete(path)
    assert.equal((await call(url)).status, 404)
    await revoke(id)
  })

  await t.test('aligned direct-link chunks are cached as separate objects, served as 206', async () => {
    const chunk = 8 * 1024 * 1024
    const path = 'large.bin'
    const { version } = await bucket.put(
      path,
      Buffer.concat([Buffer.alloc(chunk, 65), Buffer.from('tail')]),
    )
    const id = await issue(path, undefined, 'direct')
    const url = origin + '/d/' + id
    for (let i = 0; i < 2; i++)
      assert.equal(await (await call(url, { Range: 'bytes=0-1' })).text(), 'AA')
    const first = await call(url, { Range: 'bytes=0-' + (chunk - 1) })
    assert.equal(first.headers.get('X-Edge-Cache'), 'MISS')
    assert.equal((await first.arrayBuffer()).byteLength, chunk)
    const tail = { Range: 'bytes=' + chunk + '-', 'X-Edge-Version': version }
    const hit = await expectHit(url, tail, 'tail')
    assert.equal(hit.status, 206)
    assert.equal(hit.headers.get('Content-Range'), `bytes ${chunk}-${chunk + 3}/${chunk + 4}`)
    assert.equal(hit.headers.get('Content-Length'), '4')
    assert.equal(hit.headers.get('X-Edge-Version'), version)
    const seek = await call(url, { Range: 'bytes=1-4' })
    assert.equal(seek.headers.has('X-Edge-Cache'), false)
    assert.equal(await seek.text(), 'AAAA')
    assert.equal(await count(id), 3)
    await revoke(id)
    assert.equal((await call(url, tail)).status, 404)
  })

  await t.test('password download grants are scoped to one action and link', async () => {
    const path = 'locked.txt'
    await bucket.put(path, 'secret')
    const lock = { password: 'share-password' }
    const id = await issue(path, lock.password)
    const url = download(id)
    const auth = { 'X-Edge-Authorize': '1' }
    assert.equal((await post(url, { password: 'wrong' }, auth)).status, 403)
    assert.equal((await call(url, {}, 'HEAD')).status, 403)
    const grant = await post(url, lock, auth)
    assert.deepEqual(await grant.json(), { ok: true })
    const cookie = grant.headers.get('Set-Cookie')
    assert.ok(cookie.includes('Path=' + new URL(url).pathname + ';'))
    assert.match(cookie, /Max-Age=3\d{3}; HttpOnly; SameSite=Strict; Secure/)
    const Cookie = cookie.split(';')[0]
    const head = await call(url, { Cookie }, 'HEAD')
    assert.equal(head.status, 200)
    assert.equal(await count(id), 0)
    const version = head.headers.get('X-Edge-Version')
    assert.ok(version)
    assert.equal((await call(download(await issue(path, lock.password)), { Cookie })).status, 403)
    const preview = url.replace('download', 'preview')
    assert.equal(
      (await call(preview, { Cookie: Cookie.replace('edge_download', 'edge_preview') })).status,
      403,
    )
    assert.equal(await (await post(url, lock)).text(), 'secret')
    for (const Range of ['bytes=0-2', 'bytes=3-']) {
      const res = await call(url, { Cookie, Range, 'X-Edge-Version': version })
      assert.equal(res.status, 206)
      assert.equal(await res.text(), Range === 'bytes=0-2' ? 'sec' : 'ret')
    }
    assert.equal(await count(id), 2)
    const full = await call(url, { Cookie })
    assert.equal(full.headers.has('X-Edge-Cache'), false)
    assert.equal(await full.text(), 'secret')
    await revoke(id)
    assert.equal((await call(url, { Cookie })).status, 404)
  })
})
