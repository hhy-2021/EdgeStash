import type { Drive } from './drive'

export interface Env {
  R2_BUCKET: R2Bucket
  KV_STORE: KVNamespace
  ADMIN_PASSWORD: string
  DRIVE: DurableObjectNamespace<Drive>
}

export function database(env: Env) {
  return env.DRIVE.getByName('edgestash')
}

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message)
  }
}

export function json(value: unknown, status = 200) {
  return Response.json(value, {
    status,
    headers: { 'Cache-Control': 'private, no-store', 'X-Content-Type-Options': 'nosniff' },
  })
}

export async function readJson(request: Request): Promise<Record<string, unknown>> {
  const form = request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase()
  const download = new URL(request.url).pathname.endsWith('/download')
  const encoded = download && form === 'application/x-www-form-urlencoded'
  if (!encoded && form !== 'application/json') throw new HttpError(415, '请发送 JSON 数据')
  const limit = new URL(request.url).pathname.endsWith('/uploads/complete') ? 3 * 1024 * 1024 : 16384
  const reader = request.body?.getReader()
  if (!reader) throw new HttpError(400, '缺少请求内容')
  const decoder = new TextDecoder()
  let text = '',
    size = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    size += value.byteLength
    if (size > limit) {
      void reader.cancel()
      throw new HttpError(413, '请求内容过长')
    }
    text += decoder.decode(value, { stream: true })
  }
  text += decoder.decode()
  if (encoded) return { password: new URLSearchParams(text).get('password') }
  try {
    const data = JSON.parse(text)
    if (data && typeof data === 'object' && !Array.isArray(data)) return data
  } catch {}
  throw new HttpError(400, '请求内容应为 JSON 对象')
}

// R2 keys are not URLs. Decode the query once, then keep the original Unicode and spaces.
export function checkPath(value: unknown, allowRoot = false) {
  if (typeof value !== 'string') throw new HttpError(400, '缺少文件路径')
  const key = value.replace(/^\//, '')
  if (!key && allowRoot) return ''
  if (
    /[\\\x00-\x1f\x7f\uD800-\uDFFF]/u.test(key) ||
    key.split('/').some((part) => !part.trim() || ['.', '..', '.folder'].includes(part)) ||
    new TextEncoder().encode(key).length > 1024
  )
    throw new HttpError(400, '文件路径无效或过长')
  return key
}

export async function withLock<T>(env: Env, job: () => Promise<T>, path = ''): Promise<T> {
  const id = crypto.randomUUID()
  if (!(await database(env).acquire(id, path)))
    throw new HttpError(409, '目录中有其他写入操作，请稍后重试')
  try {
    return await job()
  } finally {
    await database(env)
      .release(id)
      .catch(() => console.warn('写入锁将自动过期'))
  }
}
