import { build } from 'esbuild'
import { Miniflare } from 'miniflare'

export const password = 'local-test-only'

export async function start() {
  const bundle = await build({
    entryPoints: ['worker/index.ts'],
    bundle: true,
    write: false,
    format: 'esm',
    external: ['cloudflare:workers'],
  })
  // Use isolated, non-persistent resources. No Cloudflare login or .dev.vars required.
  return new Miniflare({
    host: '127.0.0.1',
    port: 0,
    cf: false,
    enableDevRegistry: false,
    telemetry: { enabled: false },
    workers: [
      {
        config: {
          name: 'edgestash',
          compatibilityDate: '2026-06-01',
          manifest: {
            mainModule: 'worker.mjs',
            modulesRoot: process.cwd(),
            modules: { 'worker.mjs': { type: 'esm', contents: bundle.outputFiles[0].text } },
          },
          env: {
            ADMIN_PASSWORD: { type: 'text', value: password },
            KV_STORE: { type: 'kv', id: 'kv-test' },
            R2_BUCKET: { type: 'r2', name: 'r2-test' },
            DRIVE: { type: 'durable-object', worker: 'edgestash', exportName: 'Drive' },
          },
          exports: { Drive: { type: 'durable-object', storage: 'sqlite' } },
        },
        dev: { rootPath: process.cwd() },
      },
    ],
  })
}
