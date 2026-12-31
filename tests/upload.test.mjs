import assert from 'node:assert/strict'
import test from 'node:test'
import { build } from 'esbuild'

const { outputFiles } = await build({
  stdin: {
    contents: "export * from './web/upload'; export * from './web/engine'",
    resolveDir: process.cwd(),
  },
  bundle: true,
  write: false,
  format: 'esm',
})
const { Pool, send, uploadedBytes, abandonUpload, UploadMismatch } = await import(
  'data:text/javascript;base64,' + Buffer.from(outputFiles[0].contents).toString('base64')
)
const mib = 1024 * 1024
const path = '目录/大文件 #1.bin'
const file = new File([Buffer.alloc(17 * mib, 42)], '大文件 #1.bin')

function runtime(controller, checkpoint, progress = () => {}) {
  const pool = new Pool()
  pool.set(4)
  const { signal } = controller
  return { signal, checkpoint, progress, parallel: pool.schedule(signal, () => {}) }
}

function mockUploads(t, put, complete = () => Response.json({ path, size: file.size })) {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    calls.push({ url, method: init.method, body: init.body && JSON.parse(init.body) })
    if (url.endsWith('/complete')) return complete()
    return Response.json({ uploadId: 'a+/b' })
  })
  globalThis.XMLHttpRequest = class {
    upload = {}
    open(method, url) {
      assert.equal(method, 'PUT')
      this.url = new URL(url, 'https://example.org')
      assert.equal(this.url.searchParams.get('path'), path)
      this.n = Number(this.url.searchParams.get('partNumber'))
    }
    send(blob) {
      this.upload.onprogress({ loaded: blob.size })
      put(this, blob)
    }
    finish(status = 200) {
      this.status = status
      this.response = { partNumber: this.n, etag: 'tag-' + this.n }
      this.onload()
      this.onloadend()
    }
    abort() {
      this.onabort()
      this.onloadend()
    }
  }
  t.after(() => delete globalThis.XMLHttpRequest)
  return calls
}

test('concurrent upload resumes a sparse checkpoint, verifies bytes and retries only the failed part', async (t) => {
  const controller = new AbortController()
  let state = { path }
  const saved = []
  const pending = new Map()
  const retried = []
  const calls = mockUploads(t, (xhr, body) => {
    assert.equal(xhr.url.searchParams.get('uploadId'), 'a+/b')
    assert.equal(body.size, (xhr.n === 3 ? 1 : 8) * mib)
    if (controller.signal.aborted) {
      const fail = xhr.n === 1 && !retried.includes(1)
      retried.push(xhr.n)
      xhr.finish(fail ? 503 : 200)
    } else {
      pending.set(xhr.n, xhr)
      if (pending.size === 3) pending.get(3).finish()
    }
  })
  const pause = runtime(controller, async () => {
    saved.push(JSON.stringify(state))
    if (uploadedBytes(state, file.size)) controller.abort()
  })
  await assert.rejects(send(file, state, pause), { name: 'AbortError' })
  assert.equal(saved.length, 2)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].url, '/api/v1/uploads')

  state = JSON.parse(saved.at(-1))
  assert.equal(uploadedBytes(state, file.size), mib)
  const progress = []
  const resume = runtime(
    new AbortController(),
    async () => {},
    (loaded) => progress.push(loaded),
  )
  const changed = new File([file.slice(0, -1), 'x'], file.name, { lastModified: file.lastModified })
  await assert.rejects(send(changed, state, resume, true), UploadMismatch)
  assert.deepEqual(retried, [])
  assert.equal(calls.length, 1)

  await send(new File([file], file.name), state, resume, true)
  assert.deepEqual(retried.sort(), [1, 1, 2])
  assert.equal(progress[0], mib)
  assert.equal(progress.at(-1), file.size)
  assert.equal(Math.max(...progress), file.size)
  assert.equal(calls.length, 2)
  assert.equal(calls[1].url, '/api/v1/uploads/complete')
  assert.deepEqual(calls[1].body, {
    path,
    uploadId: 'a+/b',
    parts: [1, 2, 3].map((partNumber) => ({ partNumber, etag: 'tag-' + partNumber })),
  })
})

test('a lost completion response retains all parts for manual retry without assuming success', async (t) => {
  let puts = 0
  let commits = 0
  mockUploads(
    t,
    (xhr) => {
      puts++
      xhr.finish()
    },
    () => {
      if (++commits === 1) throw new TypeError('network error')
      return Response.json({ error: '同名文件已存在' }, { status: 409 })
    },
  )
  const state = { path }
  const rt = runtime(new AbortController(), async () => {})
  await assert.rejects(send(file, state, rt), /network error/)
  assert.equal(uploadedBytes(state, file.size), file.size)
  assert.equal(commits, 1)
  await assert.rejects(send(file, state, rt), /检查目标文件夹/)
  assert.equal(puts, 3)
  assert.equal(commits, 2)
})

test('only explicit cancellation deletes multipart data, a 404 resets the saved session', async (t) => {
  const state = { path }
  let status = 403
  const calls = mockUploads(t, (xhr) => xhr.finish(status))
  let saved
  const rt = runtime(new AbortController(), async () => {
    saved = structuredClone(state)
  })
  await assert.rejects(send(file, state, rt), { status: 403 })
  assert.equal(calls.length, 1)
  assert.equal(saved.session.uploadId, 'a+/b')
  status = 404
  await assert.rejects(send(file, state, rt), /从头上传/)
  assert.deepEqual(saved, { path })
  assert.deepEqual(state, { path })
  assert.equal(calls.length, 1)

  status = 403
  await assert.rejects(send(file, state, rt), { status: 403 })
  await abandonUpload(state)
  await abandonUpload(state)
  assert.deepEqual(
    calls.map((call) => call.method),
    ['POST', 'POST', 'DELETE'],
  )
  assert.deepEqual(state, { path })
})

test('up to 16 MiB uses a raw PUT without replaying an ambiguous error', async (t) => {
  const raw = new File([file.slice(0, 16 * mib)], file.name)
  let count = 0
  const calls = mockUploads(t, (xhr, body) => {
    assert.equal(xhr.url.pathname, '/api/v1/files')
    assert.equal(body, raw)
    count++
    xhr.finish(503)
  })
  const rt = runtime(new AbortController(), async () => {})
  await assert.rejects(send(raw, { path }, rt), { status: 503 })
  assert.equal(count, 1)
  assert.equal(calls.length, 0)
})
