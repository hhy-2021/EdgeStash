import assert from 'node:assert/strict'

export async function storage(base, cookie) {
  const origin = new URL(base).origin
  const root = 'storage-' + crypto.randomUUID()
  const endpoint = (name, path, extra = {}) => name + '?' + new URLSearchParams({ path, ...extra })
  const file = (path, extra) => endpoint('files', path, extra)
  const download = (path) => endpoint('download', path)
  async function request(method, route, data, headers) {
    const init = { method, headers: { Cookie: cookie, Origin: origin, ...headers }, body: data }
    if (data && typeof data === 'object' && !ArrayBuffer.isView(data)) {
      init.headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify(data)
    }
    return fetch(base + '/' + route, init)
  }
  async function call(method, route, data, status = 200) {
    const response = await request(method, route, data)
    const text = await response.text()
    assert.equal(
      response.status,
      status,
      `${method} ${route.split('?')[0]} returned ${response.status}: ${text.slice(0, 200)}`,
    )
    if (response.ok) return JSON.parse(text)
  }
  async function range(path, spec, expected, body) {
    const res = await request('GET', download(path), undefined, { Range: 'bytes=' + spec })
    assert.equal(res.status, body ? 206 : 416)
    assert.equal(res.headers.get('Content-Range'), 'bytes ' + expected)
    assert.equal(await res.text(), body)
  }

  await call('POST', 'folders', { path: root }, 201)
  assert.deepEqual((await call('GET', file(root))).items, [])
  const original = root + '/资料/测试 #+%.txt'
  await call('PUT', file(original), 'abcdef', 201)
  const list = await call('GET', file(root))
  assert.equal(list.items[0].kind, 'folder')
  assert.equal(list.items[0].path, root + '/资料')
  assert.equal(list.cursor, null)
  await call('PUT', file(original), 'x', 409)
  await call('PUT', file(original + '/child'), 'x', 409)
  await call('PUT', file(root + '/资料'), 'x', 409)
  await call('PUT', file(root + '/.folder'), 'x', 400)
  await call('PUT', file(root + '/../x'), 'x', 400)
  await call('DELETE', file(root + '/资料', { kind: 'file' }), undefined, 404)
  await call('DELETE', file(original, { kind: 'folder' }), undefined, 404)
  const head = await request('HEAD', download(original))
  assert.equal(head.status, 200)
  assert.equal(head.headers.get('Content-Length'), '6')
  assert.equal(head.headers.get('Accept-Ranges'), 'bytes')
  assert.match(head.headers.get('Content-Disposition'), /^attachment;.*filename\*=UTF-8''/)
  await range(original, '1-3', '1-3/6', 'bcd')
  await range(original, '4-', '4-5/6', 'ef')
  await range(original, '-2', '4-5/6', 'ef')
  await range(original, '6-', '*/6', '')
  await range(original, '2-1', '*/6', '')
  await range(original, '0-1,3-4', '*/6', '')

  const oldFolder = root + '/资料'
  const newFolder = root + '/已归档'
  await call('PATCH', 'files', { path: original, to: oldFolder + '/a.txt', kind: 'file' })
  await call('GET', download(original), undefined, 404)
  await call('POST', 'folders', { path: oldFolder + '/empty' }, 201)
  await call('PUT', file(oldFolder + '/empty/zero'), '', 201)
  await call('PATCH', 'files', { path: oldFolder, to: oldFolder + '/sub', kind: 'folder' }, 400)
  await call('PATCH', 'files', { path: oldFolder, to: newFolder, kind: 'folder' })
  assert.equal(await (await request('GET', download(newFolder + '/a.txt'))).text(), 'abcdef')
  await range(newFolder + '/empty/zero', '0-', '*/0', '')
  await call(
    'PATCH',
    'files',
    { path: newFolder + '/a.txt', to: newFolder + '/empty/zero', kind: 'file' },
    409,
  )
  await call('DELETE', file(newFolder + '/empty/zero', { kind: 'file' }))
  assert.deepEqual((await call('GET', file(newFolder + '/empty'))).items, [])

  // The first target fits in R2's key limit, but the marker under empty/ does not.
  const longTarget = root + '/' + 'x'.repeat(1017 - root.length)
  await call('PATCH', 'files', { path: newFolder, to: longTarget, kind: 'folder' }, 400)
  assert.deepEqual((await call('GET', file(longTarget))).items, [])
  assert.equal((await call('GET', file(newFolder))).items.length, 2)

  const same = file(root + '/race')
  const contenders = await Promise.all(['one', 'two'].map((body) => request('PUT', same, body)))
  assert.deepEqual(contenders.map((r) => r.status).sort(), [201, 409])
  await Promise.all(contenders.map((r) => r.text()))

  const path = root + '/parts.bin'
  const { uploadId } = await call('POST', 'uploads', { path }, 201)
  const part = (partNumber) => endpoint('uploads', path, { uploadId, partNumber })
  const one = await call('PUT', part(1), Buffer.alloc(5 * 1024 * 1024, 65))
  const two = await call('PUT', part(2), 'end')
  await call('GET', download(path), undefined, 404)
  await call('POST', 'uploads/complete', { path, uploadId, parts: [two, one] }, 400)
  const result = await call('POST', 'uploads/complete', { path, uploadId, parts: [one, two] }, 201)
  assert.equal(result.size, 5242883)
  await range(path, '-4', '5242879-5242882/5242883', 'Aend')

  // A concurrent single upload must win if the multipart upload isn't committed yet.
  const target = path + '.other'
  const session = await call('POST', 'uploads', { path: target }, 201)
  const pending = await call(
    'PUT',
    endpoint('uploads', target, { ...session, partNumber: 1 }),
    'partial',
  )
  await call('PUT', file(target), 'winner', 201)
  await call('POST', 'uploads/complete', { path: target, ...session, parts: [pending] }, 409)
  await call('DELETE', endpoint('uploads', target, session))
  assert.equal(await (await request('GET', download(target))).text(), 'winner')
  await call('DELETE', file(root, { kind: 'folder' }))
  await call('GET', download(path), undefined, 404)
}
