import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { promisify } from 'node:util'
import { password, start } from './start.mjs'

const execute = promisify(execFile)
const script = resolve('skills/edgestash/scripts/edgestash.py')
const candidates =
  process.platform === 'win32' ? [['py', '-3'], ['python'], ['python3']] : [['python3'], ['python']]
const python = candidates.find(([exe, ...args]) => {
  const check = 'import sys; sys.exit(sys.version_info < (3, 10))'
  return spawnSync(exe, [...args, '-c', check], { timeout: 5000 }).status === 0
})

test('EdgeStash skill CLI against the local Worker', async (t) => {
  if (!python) return t.skip('Python 3.10+ is unavailable')
  const [exe, ...prefix] = python
  const base = resolve('test-results')
  await mkdir(base, { recursive: true })
  const cwd = await mkdtemp(join(base, 'skill-'))
  t.after(() => {
    if (dirname(cwd) === base) return rm(cwd, { recursive: true, force: true })
  })
  const mf = await start()
  t.after(() => mf.dispose())
  const { origin } = await mf.ready
  const api = origin + '/api/v1'
  const login = await fetch(api + '/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ isAdmin: true, password }),
  })
  assert.equal(login.status, 200)
  const cookie = login.headers.get('Set-Cookie').split(';')[0]

  async function agent(scopes) {
    const issued = await fetch(api + '/admin/agents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookie },
      body: JSON.stringify({ name: 'skill test', scopes }),
    })
    assert.equal(issued.status, 201)
    const { key } = await issued.json()
    const env = {
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      NO_PROXY: '*',
      EDGESTASH_BASE_URL: api,
      EDGESTASH_KEY: key,
      TEST_PASSWORD: 'local-share-only',
    }
    async function invoke(args, fail) {
      const result = await execute(exe, [...prefix, script, ...args], {
        env,
        cwd,
        timeout: 30000,
      }).catch((error) => error)
      const { stdout, stderr, code = 0 } = result
      for (const secret of [key, env.TEST_PASSWORD]) assert.ok(!(stdout + stderr).includes(secret))
      assert.equal(code !== 0, fail, args.join(' ') + ' ' + stderr)
      const data = JSON.parse(fail ? stderr : stdout)
      if (fail) assert.ok(data.error)
      return data
    }
    return { run: (...args) => invoke(args, false), fail: (...args) => invoke(args, true) }
  }

  const { run, fail } = await agent(['read', 'write', 'share', 'direct', 'delete'])
  await t.test('Unicode paths, links, no overwrite and confirmed single-file deletion', async () => {
    const folder = '资料 共享'
    const name = '报告 #+%.bin'
    const path = folder + '/' + name
    const bytes = Buffer.from([0, 10, 13, 128, 255])
    await writeFile(join(cwd, name), bytes)
    assert.equal((await run('session')).role, 'agent')
    await run('mkdir', folder)
    assert.equal((await run('list')).items[0].path, folder)
    const upload = ['upload', name, '--folder', folder]
    const startTime = Date.now()
    const file = await run(...upload, '--share', '--direct', '--expires', '1h')
    assert.equal(file.path, path)
    assert.equal((await run('list', folder)).items[0].path, path)
    assert.equal(file.share.url, origin + '/s/' + file.share.id)
    assert.equal(file.direct.url, origin + '/d/' + file.direct.id)
    for (const link of [file.share, file.direct]) {
      assert.ok(link.expires >= startTime + 3600000 && link.expires <= Date.now() + 3600000)
    }
    for (const url of [api + '/shares/' + file.share.id + '/download', file.direct.url]) {
      const response = await fetch(url, { redirect: 'error' })
      assert.equal(response.status, 200)
      assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes)
    }
    await fail('share', path, '--password-env', 'EDGESTASH_KEY')
    assert.equal((await run('share', path, '--password-env', 'TEST_PASSWORD')).protected, true)
    assert.equal((await run('direct', path, '--expires', 'permanent')).expires, null)
    await writeFile(join(cwd, name), 'do not overwrite')
    await fail(...upload)
    await fail('download', path, name)
    assert.equal(await readFile(join(cwd, name), 'utf8'), 'do not overwrite')
    await fail('delete', path)
    await fail('delete', path, '--conf')
    await fail('delete', folder, '--confirm')
    await run('download', path, '下载 副本.bin')
    assert.deepEqual(await readFile(join(cwd, '下载 副本.bin')), bytes)
    await run('delete', path, '--confirm')
    assert.deepEqual((await run('list', folder)).items, [])
  })

  await t.test('reports an uploaded file even if creating its link is denied', async () => {
    const writer = await agent(['write'])
    await writeFile(join(cwd, 'partial.txt'), 'saved')
    const result = await writer.fail('upload', 'partial.txt', '--share')
    assert.equal(result.uploaded, true)
    assert.equal(result.path, 'partial.txt')
    assert.equal(result.size, 5)
    assert.match(result.error, /403/)
    await run('download', result.path, 'saved.txt')
    assert.equal(await readFile(join(cwd, 'saved.txt'), 'utf8'), 'saved')
  })

  await t.test('multipart upload preserves all bytes, including a one-byte final part', async () => {
    const bytes = Buffer.alloc(16 * 1024 * 1024 + 1, 42)
    bytes[0] = 1
    bytes[bytes.length - 1] = 2
    await writeFile(join(cwd, 'parts.bin'), bytes)
    await run('upload', 'parts.bin')
    const bucket = await mf.getR2Bucket('R2_BUCKET')
    const object = await bucket.get('parts.bin')
    assert.match(object.etag, /-3$/)
    assert.ok(bytes.equals(Buffer.from(await object.arrayBuffer())))
  })
})
