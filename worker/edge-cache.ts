import { digest } from './auth'
import type { Env } from './common'
import { downloadChunkSize as chunkSize } from '../shared/transfers'

export interface HotLink {
  ctx: ExecutionContext
  id: string
  size: number
  expires: number | null
}

const namespace = 'edgestash:chunks:v1'

// Each cached item is at most one download chunk, including a shorter final
// chunk. Arbitrary media seeks must not create unlimited variants of a file.
export async function cachedChunk(
  request: Request,
  env: Env,
  link: HotLink,
  version: string,
  range?: { offset: number; length: number },
) {
  const { offset, length } = range ?? { offset: 0, length: link.size }
  if (!length || offset % chunkSize || length !== Math.min(chunkSize, link.size - offset)) return
  const { origin, protocol, hostname } = new URL(request.url)
  if (protocol !== 'https:' || hostname.endsWith('.workers.dev') || hostname === 'localhost') return
  const ttl = Math.min(600, Math.floor(((link.expires ?? Infinity) - Date.now()) / 1000))
  if (ttl < 1) return
  try {
    // Named cache only. No public URL, link ID, user headers or filename
    // in the cache request. The Worker has no route for these internal keys.
    const key = await digest(
      JSON.stringify([namespace, link.id, version, offset, length, env.ADMIN_PASSWORD]),
    )
    const url = origin + '/api/_chunks/' + key
    const cache = await caches.open(namespace)
    const hit = await cache.match(url)
    if (hit && (hit.status !== 200 || Number(hit.headers.get('Content-Length')) !== length)) {
      await hit.body?.cancel()
      return
    }
    return {
      body: hit?.body,
      save(response: Response) {
        // Cloudflare rejects 206 in Cache.put. Store only the raw bytes as
        // an independent 200 and recreate all public headers from fresh R2 metadata.
        const put = async () => {
          const copy = response.clone()
          try {
            await cache.put(
              url,
              new Response(copy.body, {
                headers: {
                  'Content-Length': String(length),
                  'Content-Type': 'application/octet-stream',
                  'Cache-Control': `s-maxage=${ttl}, no-transform`,
                },
              }),
            )
          } finally {
            if (copy.body && !copy.body.locked) await copy.body.cancel()
          }
        }
        link.ctx.waitUntil(put().catch(() => {}))
      },
    }
  } catch {
    // The Cache API is best effort. Always allow a normal R2 read.
    return
  }
}
