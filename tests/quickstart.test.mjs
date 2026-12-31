import test from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { resolve, join, dirname } from 'node:path'

// Exercise the launcher without authenticating, creating buckets or publishing.
function fixture(t) {
  const base = resolve('test-results')
  mkdirSync(base, { recursive: true })
  const cwd = mkdtempSync(join(base, 'quickstart-'))
  t.after(() => {
    if (dirname(cwd) === base) rmSync(cwd, { recursive: true, force: true })
  })
  const path = (name) => join(cwd, name)
  mkdirSync(path('scripts'))
  mkdirSync(path('node_modules/wrangler/bin'), { recursive: true })
  copyFileSync('wrangler.jsonc', path('wrangler.jsonc'))
  copyFileSync('scripts/quickstart.mjs', path('scripts/quickstart.mjs'))
  writeFileSync(
    path('node_modules/wrangler/bin/wrangler.js'),
    `
    const fs=require('node:fs')
    const args=process.argv.slice(2)
    fs.appendFileSync('calls',JSON.stringify(args)+'\\n')
    if(!args.includes('--config') || !fs.existsSync(args[args.indexOf('--config')+1])) process.exit(2)
    if (args[0]==='deploy' && fs.existsSync('fail')) process.exit(1)
    if (args[0]==='secret' && args[1]==='list')
      console.log(fs.existsSync('initialized')?'[{"name":"ADMIN_PASSWORD","type":"secret_text"}]':'[]')
    if(args[0]==='secret' && args[1]==='put') fs.writeFileSync('initialized','yes')
  `,
  )
  return {
    path,
    run: (...args) =>
      spawnSync(process.execPath, ['scripts/quickstart.mjs', ...args], { cwd, encoding: 'utf8' }),
    config: () => JSON.parse(readFileSync(path('wrangler.quick.jsonc'), 'utf8')),
    calls: () =>
      readFileSync(path('calls'), 'utf8')
        .trim()
        .split('\n')
        .map((s) => JSON.parse(s)),
  }
}

test('a fresh local install uses a separate Worker and preserves the password on update', (t) => {
  const { run, config, calls, path } = fixture(t)
  const first = run()
  assert.equal(first.status, 0, first.stderr)
  const initial = config()
  assert.match(initial.name, /^edgestash-[a-f0-9]{10}$/)
  assert.deepEqual(initial.r2_buckets, [{ binding: 'R2_BUCKET' }])
  assert.deepEqual(initial.kv_namespaces, [{ binding: 'KV_STORE' }])
  assert.equal(initial.durable_objects.bindings[0].name, 'DRIVE')
  assert.equal(initial.vars, undefined)
  assert.equal(initial.keep_vars, true)
  initial.kv_namespaces[0].id = 'a'.repeat(32)
  initial.r2_buckets[0].bucket_name = initial.name + '-files'
  writeFileSync(path('wrangler.quick.jsonc'), JSON.stringify(initial))
  assert.equal(run().status, 0)
  assert.deepEqual(config(), initial)
  assert.equal(calls().filter((argv) => argv.includes('ADMIN_PASSWORD')).length, 1)
  assert.ok(calls().every((argv) => argv.at(-1) === 'wrangler.quick.jsonc'))
})

test('the launcher leaves production configs alone and a dry-run does not set secrets', (t) => {
  const { run, path, calls } = fixture(t)
  writeFileSync(path('wrangler.local.jsonc'), '{}')
  assert.notEqual(run().status, 0)
  assert(!existsSync(path('calls')))
  assert.equal(run('--dry-run').status, 0)
  assert.equal(calls().length, 1)
  assert.ok(calls()[0].includes('--dry-run'))
  assert(!readdirSync(path('.')).some((f) => f.startsWith('wrangler.check-')))
  assert(!existsSync(path('wrangler.quick.jsonc')))
})

test('a failed deployment cannot prompt for a secret and a retry reuses the original name', (t) => {
  const { path, run, calls, config } = fixture(t)
  writeFileSync(path('fail'), '')
  assert.notEqual(run().status, 0)
  const before = config()
  assert.equal(calls().length, 1)
  rmSync(path('fail'))
  assert.equal(run().status, 0)
  assert.deepEqual(config(), before)
  assert.equal(calls().at(-1)[2], 'ADMIN_PASSWORD')
})
