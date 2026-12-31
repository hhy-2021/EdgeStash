import assert from 'node:assert/strict'
import test from 'node:test'
import { createContext, runInContext } from 'node:vm'
import { fixture } from './doc-fixture.mjs'
import { build } from 'vite'

// Exercise the actual browser bundle with the same message boundary as the
// preview worker. No Office installation or binary test assets required.
const { output } = await build({
  logLevel: 'error',
  build: {
    write: false,
    rolldownOptions: { input: 'web/legacyDoc.ts', preserveEntrySignatures: 'strict' },
  },
})
const worker = output.find((item) => item.fileName.includes('legacyDoc.worker')).source

function preview(input) {
  let reply
  const self = {
    postMessage: (result) => {
      reply = result
    },
  }
  const context = createContext({
    self,
    TextDecoder,
    importScripts(url) {
      const asset = output.find((item) => '/' + item.fileName === url)
      runInContext(String(asset.source), context)
    },
  })
  runInContext(String(worker), context)
  self.onmessage({ data: Uint8Array.from(input).buffer })
  return reply
}

test('DOC text crosses ANSI and Unicode pieces, keeping field results and omitting footers', () => {
  for (const flags of [0, 0x200]) {
    assert.equal(preview(fixture(flags)).text, 'First 中文\n第二段')
  }
})

test('DOC preview refuses encrypted documents and invalid stream references', () => {
  for (const input of [fixture(0x100), fixture(0, true), Buffer.alloc(256)]) {
    assert.equal(preview(input).text, undefined)
  }
})
