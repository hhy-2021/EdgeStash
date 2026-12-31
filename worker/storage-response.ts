import { HttpError, type Env } from './common'
import { cachedChunk, type HotLink } from './edge-cache'
import { downloadChunkSize } from '../shared/transfers'

// Never reflect untrusted R2/upload headers into same-origin responses.
const formats = new Map(
  Object.entries({
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    png: 'image/png',
    gif: 'image/gif',
    webp: 'image/webp',
    avif: 'image/avif',
    bmp: 'image/bmp',
    svg: 'image/svg+xml',
    ico: 'image/x-icon',
    mp4: 'video/mp4',
    webm: 'video/webm',
    mov: 'video/quicktime',
    ogv: 'video/ogg',
    mp3: 'audio/mpeg',
    wav: 'audio/wav',
    flac: 'audio/flac',
    ogg: 'audio/ogg',
    m4a: 'audio/mp4',
    aac: 'audio/aac',
    opus: 'audio/ogg',
    txt: 'text/plain; charset=utf-8',
    md: 'text/plain; charset=utf-8',
    json: 'application/json; charset=utf-8',
    pdf: 'application/pdf',
  }),
)

export function mediaType(path: string) {
  const name = path.slice(path.lastIndexOf('/') + 1)
  return name.includes('.')
    ? formats.get(name.slice(name.lastIndexOf('.') + 1).toLowerCase())
    : undefined
}

function headersFor(path: string, object: R2Object, inline: boolean) {
  const name = encodeURIComponent(path.slice(path.lastIndexOf('/') + 1)).replace(
    /['()*]/g,
    (c) => '%' + c.charCodeAt(0).toString(16),
  )
  const type = mediaType(path)
  const disposition = inline && type ? 'inline' : 'attachment'
  // SVG is an active document when opened in its own tab. Isolate its origin,
  // disable scripting and external resources, and allow only embedded styles.
  const csp =
    type === 'image/svg+xml'
      ? "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'"
      : "default-src 'none'; media-src 'self'; img-src 'self'; object-src 'self'; frame-ancestors 'self'"
  return new Headers({
    'Content-Type': type ?? 'application/octet-stream',
    'Content-Disposition': `${disposition}; filename*=UTF-8''${name}`,
    'Content-Security-Policy': csp,
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'private, no-store, no-transform',
    'Accept-Ranges': 'bytes',
    'X-Edge-Version': object.version,
    'Last-Modified': object.uploaded.toUTCString(),
    ETag: object.httpEtag,
  })
}

function parseRange(input: string, size: number) {
  const match = /^bytes=(\d*)-(\d*)$/i.exec(input.trim())
  if (!match || !size || (!match[1] && !match[2])) return null
  const start = match[1] ? Number(match[1]) : Math.max(0, size - Number(match[2]))
  const end = !match[1] || !match[2] ? size - 1 : Math.min(size - 1, Number(match[2]))
  return start <= end ? { offset: start, length: end - start + 1 } : null
}

function explicitRange(input: string) {
  const match = /^bytes=(\d+)-(\d+)$/i.exec(input)
  if (!match) return
  const offset = Number(match[1])
  const end = Number(match[2])
  if (end < offset || !Number.isSafeInteger(end + 1) || end - offset >= downloadChunkSize) return
  return { offset, length: end - offset + 1 }
}

function unsatisfiable(info: R2Object) {
  return new Response(null, {
    status: 416,
    headers: {
      'Content-Range': `bytes */${info.size}`,
      'Accept-Ranges': 'bytes',
      'X-Edge-Version': info.version,
      'Cache-Control': 'no-store',
    },
  })
}

function validate(
  object: R2Object | null,
  expected: string | undefined,
  requested: string | null,
): asserts object is R2Object {
  if (!object) throw new HttpError(404, '找不到文件')
  if (expected !== undefined && object.version !== expected) {
    throw new HttpError(410, '文件已更换，请联系分享者获取新链接')
  }
  if (requested !== null && object.version !== requested) {
    throw new HttpError(412, '文件版本已变更，请重新下载')
  }
}

export async function serveFile(
  request: Request,
  env: Env,
  path: string,
  inline: boolean,
  expectedVersion?: string,
  hot?: HotLink,
): Promise<Response> {
  const bucket = env.R2_BUCKET
  const head = request.method === 'HEAD'
  const input = request.headers.get('Range')
  const requested = request.headers.get('X-Edge-Version')
  const ifRange = request.headers.get('If-Range')
  // R2 returns the version, total size and actual range together with the
  // stream. A pinned chunk can skip HEAD without trusting any client metadata.
  let range =
    request.method === 'GET' && !hot && requested && input && ifRange === null
      ? explicitRange(input)
      : undefined
  let info: R2Object | null = null
  if (head || (input && !range)) {
    info = await bucket.head(path)
    validate(info, expectedVersion, requested)
    if (input && (!ifRange || ifRange === info.httpEtag || ifRange === info.uploaded.toUTCString())) {
      const parsed = parseRange(input, info.size)
      if (!parsed) return unsatisfiable(info)
      range = parsed
    }
  }

  const cached =
    hot && expectedVersion ? await cachedChunk(request, env, hot, expectedVersion, range) : undefined
  let body = cached?.body ?? null
  if (body) {
    // Never serve a cached copy after a replacement or deletion in R2.
    try {
      info ??= await bucket.head(path)
      validate(info, expectedVersion, requested)
    } catch (error) {
      await body.cancel()
      throw error
    }
  } else if (!head) {
    let object: R2ObjectBody | R2Object | null
    try {
      object = await bucket.get(
        path,
        range && info ? { range, onlyIf: { etagMatches: info.etag } } : { range },
      )
    } catch (error) {
      // An out-of-bounds R2 read can throw without returning the file size.
      if (!range || info) throw error
      const current = await bucket.head(path)
      validate(current, expectedVersion, requested)
      if (range.offset >= current.size) return unsatisfiable(current)
      throw error
    }
    try {
      validate(object, expectedVersion, requested)
      if (!('body' in object) || (range && info && info.version !== object.version)) {
        throw new HttpError(409, '读取期间文件有变更，请重试')
      }
      if (range && !info) {
        if (range.offset >= object.size) {
          await object.body.cancel()
          return unsatisfiable(object)
        }
        range.length = Math.min(range.length, object.size - range.offset)
        const actual = object.range
        if (
          !actual ||
          !('offset' in actual) ||
          actual.offset !== range.offset ||
          actual.length !== range.length
        )
          throw new HttpError(502, '读取的文件范围异常，请重试')
      }
    } catch (error) {
      if (object && 'body' in object) await object.body.cancel()
      throw error
    }
    info = object
    body = object.body
  }
  validate(info, expectedVersion, requested)
  const headers = headersFor(path, info, inline)
  if (cached) headers.set('X-Edge-Cache', cached.body ? 'HIT' : 'MISS')
  headers.set('Content-Length', String(range?.length ?? info.size))
  if (range) {
    const end = range.offset + range.length - 1
    headers.set('Content-Range', `bytes ${range.offset}-${end}/${info.size}`)
  }
  const response = new Response(body, { status: range ? 206 : 200, headers })
  if (cached && !cached.body) cached.save(response)
  return response
}
