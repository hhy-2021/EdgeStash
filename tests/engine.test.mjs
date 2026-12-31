import assert from 'node:assert/strict'
import test from 'node:test'
import { build } from 'esbuild'
import { setTimeout as sleep } from 'node:timers/promises'

const { outputFiles } = await build({
  entryPoints: ['web/engine.ts'],
  bundle: true,
  write: false,
  format: 'esm',
})
const { Pool } = await import(
  'data:text/javascript;base64,' + Buffer.from(outputFiles[0].contents).toString('base64')
)

for (const mode of [1, 4, 8])
  test('pool limits active requests across files to ' + mode, async () => {
    const pool = new Pool()
    pool.set(mode)
    let active = 0,
      peak = 0
    const done = new Set()
    await Promise.all(
      [0, 1, 2].map((file) => {
        const parallel = pool.schedule(new AbortController().signal, () => {})
        return parallel(
          Array.from({ length: 13 }, (_, i) => i),
          async (i) => {
            peak = Math.max(peak, ++active)
            await sleep(2)
            done.add(file + '-' + i)
            active--
          },
        )
      }),
    )
    assert.equal(done.size, 39)
    assert.equal(active, 0)
    assert.equal(peak, mode)
  })

test('first failure stops sibling lanes and releases all slots for later jobs', async () => {
  const pool = new Pool()
  pool.set(4)
  const parallel = pool.schedule(new AbortController().signal, () => {})
  let stopped = 0
  await assert.rejects(
    parallel([0, 1, 2, 3, 4, 5], async (i, signal) => {
      if (i === 0) {
        await sleep(8)
        throw new Error('broken')
      }
      await sleep(500, undefined, { signal }).catch(() => {
        stopped++
      })
    }),
    /broken/,
  )
  assert.equal(stopped, 3)
  const done = []
  await parallel([0, 1, 2, 3], async (i) => {
    done.push(i)
  })
  assert.deepEqual(done, [0, 1, 2, 3])
})
