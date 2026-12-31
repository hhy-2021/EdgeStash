import { checkPath, HttpError, json, readJson, withLock, type Env } from './common'
import { mediaType } from './storage-response'
import { move, remove } from './storage-move'

export { serveFile } from './storage-response'

async function list(bucket: R2Bucket, query: URLSearchParams) {
  const path = checkPath(query.get('path') ?? '', true)
  const prefix = path ? path + '/' : ''
  const result = await bucket.list({
    prefix,
    delimiter: '/',
    cursor: query.get('cursor') || undefined,
    limit: 200,
  })
  const folders = result.delimitedPrefixes.map((key) => ({
    name: key.slice(prefix.length, -1),
    path: key.slice(0, -1),
    kind: 'folder',
    size: 0,
    modified: null,
  }))
  const files = result.objects
    .filter((o) => o.key !== prefix && o.key !== prefix + '.folder')
    .map((o) => ({
      name: o.key.slice(prefix.length),
      path: o.key,
      kind: 'file',
      size: o.size,
      modified: o.uploaded.getTime(),
    }))
  return json({ items: [...folders, ...files], cursor: result.truncated ? result.cursor : null })
}

// R2 has a flat keyspace. Keep /a and /a/b from being created as two files
// even when the parent folder was implied by an upload and has no marker.
async function requireAvailable(bucket: R2Bucket, path: string) {
  const parents: string[] = []
  for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1)) {
    parents.push(path.slice(0, i))
  }
  const [file, folder] = await Promise.all([
    bucket.head(path),
    bucket.list({ prefix: path + '/', limit: 1 }),
  ])
  if (file || folder.objects.length) throw new HttpError(409, '同名文件或文件夹已存在')
  for (let i = 0; i < parents.length; i += 6) {
    const entries = await Promise.all(parents.slice(i, i + 6).map((p) => bucket.head(p)))
    if (entries.some(Boolean)) throw new HttpError(409, '目标路径中的某一层是文件')
  }
}

function metadata(path: string) {
  return { httpMetadata: { contentType: mediaType(path) ?? 'application/octet-stream' } }
}

function uploadBody(request: Request) {
  if (request.body && !request.headers.has('Content-Length')) {
    throw new HttpError(411, '请提供 Content-Length，或分片上传文件')
  }
  return request.body
}

function resume(bucket: R2Bucket, path: string, uploadId: unknown) {
  if (typeof uploadId !== 'string' || !uploadId.trim() || uploadId.length > 4096) {
    throw new HttpError(400, '分片上传标识无效')
  }
  return bucket.resumeMultipartUpload(path, uploadId)
}

function readParts(input: unknown): R2UploadedPart[] {
  if (!Array.isArray(input) || !input.length || input.length > 10000) {
    throw new HttpError(400, '请提交 1 至 10000 个分片')
  }
  return input.map((part, i) => {
    if (
      part?.partNumber !== i + 1 ||
      typeof part.etag !== 'string' ||
      !part.etag ||
      part.etag.length > 256
    ) {
      throw new HttpError(400, '分片列表应从 1 开始按顺序提供编号和 etag')
    }
    return { partNumber: i + 1, etag: part.etag }
  })
}

async function multipart(request: Request, env: Env, query: URLSearchParams, complete: boolean) {
  const bucket = env.R2_BUCKET
  if (request.method === 'POST') {
    const data = await readJson(request)
    const path = checkPath(data.path)
    if (!complete) {
      await requireAvailable(bucket, path)
      const { uploadId } = await bucket.createMultipartUpload(path, metadata(path))
      return json({ uploadId }, 201)
    }
    const upload = resume(bucket, path, data.uploadId)
    const parts = readParts(data.parts)
    // R2 complete() does not provide a conditional write. Recheck under the
    // same lock as single uploads without locking across part transfers.
    return withLock(
      env,
      async () => {
        await requireAvailable(bucket, path)
        const object = await upload.complete(parts).catch((error: unknown) => {
          if (error instanceof Error && error.message.endsWith('(10024)'))
            throw new HttpError(404, '上传已结束或不存在，请重新上传文件')
          throw new HttpError(409, '无法合并分片，请检查上传标识、分片大小和 etag')
        })
        return json({ path, size: object.size }, 201)
      },
      path,
    )
  }
  if (!complete && (request.method === 'PUT' || request.method === 'DELETE')) {
    const path = checkPath(query.get('path'))
    const upload = resume(bucket, path, query.get('uploadId'))
    if (request.method === 'DELETE') {
      await upload.abort().catch(() => {
        throw new HttpError(409, '分片上传已结束或无法取消')
      })
      return json({ path })
    }
    const n = Number(query.get('partNumber'))
    const body = uploadBody(request)
    if (!Number.isInteger(n) || n < 1 || n > 10000 || !body)
      throw new HttpError(400, '无效的分片编号或内容')
    const part = await upload.uploadPart(n, body).catch((error: unknown) => {
      if (error instanceof Error && error.message.endsWith('(10024)')) {
        throw new HttpError(404, '上传已结束或不存在，请重新上传文件')
      }
      throw new HttpError(503, '分片写入失败，请稍后重试')
    })
    return json({ partNumber: part.partNumber, etag: part.etag })
  }
  throw new HttpError(405, '不支持此操作')
}

export async function files(request: Request, env: Env, route: string): Promise<Response> {
  const bucket = env.R2_BUCKET
  const query = new URL(request.url).searchParams
  if (route === '/api/v1/uploads' || route === '/api/v1/uploads/complete') {
    return multipart(request, env, query, route.endsWith('/complete'))
  }
  if (route === '/api/v1/folders' && request.method === 'POST') {
    const path = checkPath((await readJson(request)).path)
    const key = path + '/.folder'
    if (new TextEncoder().encode(key).length > 1024) throw new HttpError(400, '文件夹路径过长')
    return withLock(
      env,
      async () => {
        await requireAvailable(bucket, path)
        if (!(await bucket.put(key, null, { onlyIf: new Headers({ 'If-None-Match': '*' }) }))) {
          throw new HttpError(409, '文件夹已存在')
        }
        return json({ path }, 201)
      },
      path,
    )
  }
  if (route !== '/api/v1/files') throw new HttpError(404, '找不到该接口')
  switch (request.method) {
    case 'GET':
      return list(bucket, query)
    case 'PUT': {
      const path = checkPath(query.get('path'))
      const body = uploadBody(request)
      return withLock(
        env,
        async () => {
          await requireAvailable(bucket, path)
          const object = await bucket.put(path, body, {
            ...metadata(path),
            onlyIf: new Headers({ 'If-None-Match': '*' }),
          })
          if (!object) throw new HttpError(409, '文件已存在')
          return json({ path, size: object.size }, 201)
        },
        path,
      )
    }
    case 'DELETE': {
      const path = checkPath(query.get('path'))
      return withLock(env, () => remove(bucket, path, query.get('kind')), path)
    }
    case 'PATCH': {
      const data = await readJson(request)
      const path = checkPath(data.path)
      const to = checkPath(data.to)
      if (to === path || to.startsWith(path + '/')) throw new HttpError(400, '不能移动到自身或下级目录')
      if (path.startsWith(to + '/')) throw new HttpError(409, '目标文件夹已存在')
      const relocate = async () => {
        await requireAvailable(bucket, to)
        return move(bucket, path, to, data.kind)
      }
      // Fail-fast leases on the two affected subtrees keep unrelated uploads available.
      return withLock(env, () => withLock(env, relocate, to), path)
    }
    default:
      throw new HttpError(405, '不支持此操作')
  }
}
