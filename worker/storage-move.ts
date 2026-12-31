import { HttpError, json } from './common'

// The caller holds a ten-minute write lease. Stop well before it expires.
function checkTime(start: number) {
  if (Date.now() - start > 9 * 60_000) throw new HttpError(409, '操作时间过长，请分批处理')
}

async function* entries(bucket: R2Bucket, path: string, kind: unknown) {
  if (kind === 'file') {
    const file = await bucket.head(path)
    if (!file) throw new HttpError(404, '找不到文件')
    yield [file]
    return
  }
  if (kind !== 'folder') throw new HttpError(400, '请指定 file 或 folder')
  let cursor: string | undefined
  do {
    const page = await bucket.list({ prefix: path + '/', cursor, limit: 500 })
    if (!cursor && !page.objects.length) throw new HttpError(404, '找不到文件夹')
    yield page.objects
    cursor = page.truncated ? page.cursor : undefined
  } while (cursor)
}

export async function remove(bucket: R2Bucket, path: string, kind: unknown) {
  const start = Date.now()
  let deleted = 0
  try {
    for await (const group of entries(bucket, path, kind)) {
      checkTime(start)
      await bucket.delete(group.map((o) => o.key))
      deleted += group.length
    }
  } catch (error) {
    if (deleted) throw new HttpError(409, '部分内容已删除，请刷新后重试剩余项目')
    throw error
  }
  return json({ path })
}

async function openSource(bucket: R2Bucket, source: R2Object, range?: R2Range) {
  const object = await bucket.get(source.key, { range, onlyIf: { etagMatches: source.etag } })
  if (!object || !('body' in object)) throw new HttpError(409, '原文件已变更，请刷新后重试')
  if (object.version !== source.version) {
    await object.body.cancel()
    throw new HttpError(409, '原文件已变更，请刷新后重试')
  }
  return object
}

async function copy(bucket: R2Bucket, source: R2Object, target: string, start: number) {
  const first = await openSource(bucket, source)
  const metadata = {
    httpMetadata: first.httpMetadata,
    customMetadata: first.customMetadata,
    storageClass: first.storageClass,
  }
  const gib = 2 ** 30
  if (source.size < 5 * gib - 5 * 2 ** 20) {
    const result = await bucket.put(target, first.body, {
      ...metadata,
      onlyIf: new Headers({ 'If-None-Match': '*' }),
    })
    if (!result) throw new HttpError(409, '目标文件已存在')
    return result
  }

  // R2 single writes are limited to just under 5 GiB. Stream larger copies in
  // equal-size ranges so no file or individual part needs to fit in memory.
  await first.body.cancel()
  const upload = await bucket.createMultipartUpload(target, metadata)
  const parts: R2UploadedPart[] = []
  try {
    for (let offset = 0; offset < source.size; offset += gib) {
      checkTime(start)
      const part = await openSource(bucket, source, {
        offset,
        length: Math.min(source.size - offset, gib),
      })
      parts.push(await upload.uploadPart(parts.length + 1, part.body))
    }
    checkTime(start)
    if (await bucket.head(target)) throw new HttpError(409, '目标文件已存在')
    return await upload.complete(parts)
  } catch (error) {
    await upload.abort().catch(() => {})
    throw error
  }
}

async function verify(bucket: R2Bucket, path: string, kind: unknown, versions: Map<string, string>) {
  let count = 0
  for await (const group of entries(bucket, path, kind)) {
    if (group.some((o) => versions.get(o.key) !== o.version)) return false
    count += group.length
  }
  return count === versions.size
}

export async function move(bucket: R2Bucket, path: string, to: string, kind: unknown) {
  const start = Date.now()
  const originals = new Map<string, string>()
  const copies = new Map<string, string>()
  try {
    for await (const group of entries(bucket, path, kind)) {
      for (let i = 0; i < group.length; i += 3) {
        checkTime(start)
        const jobs = group.slice(i, i + 3).map(async (file) => {
          const target = to + file.key.slice(path.length)
          if (new TextEncoder().encode(target).length > 1024) throw new HttpError(400, '目标路径过长')
          const saved = await copy(bucket, file, target, start)
          originals.set(file.key, file.version)
          copies.set(target, saved.version)
          if (saved.size !== file.size) throw new HttpError(409, '目标文件大小不一致')
        })
        const failure = (await Promise.allSettled(jobs)).find((job) => job.status === 'rejected')
        if (failure) throw failure.reason
      }
    }
    if (!(await verify(bucket, path, kind, originals)) || !(await verify(bucket, to, kind, copies))) {
      throw new HttpError(409, '移动期间文件发生变化，请检查两个位置')
    }
  } catch (error) {
    // Never delete a changed destination or a source on a failed copy.
    if (copies.size) {
      try {
        for await (const group of entries(bucket, to, kind)) {
          checkTime(start)
          const unchanged = group.filter((o) => copies.get(o.key) === o.version)
          if (unchanged.length) await bucket.delete(unchanged.map((o) => o.key))
        }
      } catch {
        throw new HttpError(409, '移动中断，原文件未删除。请检查目标目录中的副本')
      }
    }
    if (error instanceof HttpError) throw error
    throw new HttpError(409, '复制失败，原文件未删除。请分批移动或稍后重试')
  }

  // After the copy and both verifications succeed, delete only the exact set
  // originally copied. A cleanup failure must leave the destination intact.
  try {
    const keys = [...originals.keys()]
    for (let i = 0; i < keys.length; i += 1000) {
      checkTime(start)
      await bucket.delete(keys.slice(i, i + 1000))
    }
  } catch {
    throw new HttpError(409, '已复制到目标位置，部分原文件可能保留，请刷新后检查')
  }
  return json({ path: to })
}
