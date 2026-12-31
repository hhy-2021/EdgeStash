import { downloadChunkSize as partSize } from '../shared/transfers'
import * as cache from './downloadCache'
import { retry, type Runtime } from './engine'

const memoryLimit = 64 * 1024 * 1024
const temporaryFolder = 'edgestash-downloads'

type SaveWindow = Window & {
  showSaveFilePicker?: (options: { suggestedName: string }) => Promise<FileSystemFileHandle>
}

// The picker needs transient user activation. Open it on the click, even if
// this download will have to wait in the queue. Never auto-save after Cancel.
export async function chooseDestination(name: string, size: number) {
  if (size <= memoryLimit) return
  try {
    return await (window as SaveWindow).showSaveFilePicker?.({ suggestedName: name })
  } catch (error) {
    if (error instanceof DOMException && ['AbortError', 'NotAllowedError'].includes(error.name))
      return null
    // The browser may expose the method but deny access in this context.
  }
}

function saveLink(url: string, name: string) {
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
}

function saveBlob(blob: Blob, name: string, remove?: () => Promise<void>) {
  const url = URL.createObjectURL(blob.slice(0, blob.size, 'application/octet-stream'))
  saveLink(url, name)
  // Give the browser time to copy a disk-backed blob before removing it.
  setTimeout(
    () => {
      URL.revokeObjectURL(url)
      void remove?.()
    },
    remove ? 10 * 60_000 : 60_000,
  )
}

// This fallback hands the stream to the browser's own download manager.
// Do not put a share password in the URL, history or a link target.
function nativeDownload(url: string, name: string, password?: string) {
  if (password === undefined) return saveLink(url, name)
  const form = document.createElement('form')
  const input = document.createElement('input')
  form.method = 'post'
  form.action = url
  input.type = 'hidden'
  input.name = 'password'
  input.value = password
  form.append(input)
  document.body.append(form)
  form.submit()
  form.remove()
}

export async function cleanTemporaryFiles() {
  await cache.sweep().catch(() => {})
  try {
    const root = await navigator.storage.getDirectory()
    const dir = await root.getDirectoryHandle(temporaryFolder)
    // A previous tab may have closed before its cleanup timer fired.
    for await (const key of dir.keys()) {
      const timestamp = Number(key.split('-')[0])
      if (timestamp < Date.now() - 86_400_000) await dir.removeEntry(key)
    }
  } catch {
    // No previous downloads or storage access unavailable.
  }
}

async function availableSpace() {
  try {
    const { usage, quota } = await navigator.storage.estimate()
    if (quota) return (quota - (usage ?? 0)) / 1.1
  } catch {
    // A missing estimate need not mean storage is unavailable.
  }
  return Infinity
}

async function temporaryFile() {
  try {
    const root = await navigator.storage.getDirectory()
    const dir = await root.getDirectoryHandle(temporaryFolder, { create: true })
    const key = Date.now() + '-' + crypto.randomUUID()
    const remove = () => dir.removeEntry(key).catch(() => {})
    const handle = await dir.getFileHandle(key, { create: true })
    if (typeof handle.createWritable !== 'function') {
      await remove()
      return
    }
    return { handle, remove }
  } catch {
    // Storage may be disabled in private browsing.
  }
}

export type DownloadState = {
  url: string
  protected: boolean
  session?: { key: string; version: string; loaded: number; limited?: boolean }
}

export function downloadedBytes(state: DownloadState, total: number) {
  return Math.min(total, state.session?.loaded ?? 0)
}

export async function abandonDownload(state: DownloadState) {
  if (!state.session) return
  const { key } = state.session
  delete state.session
  await cache.remove(key).catch(() => {})
}

function post(password: string, authorize = false): RequestInit {
  const headers = new Headers({ 'Content-Type': 'application/json' })
  if (authorize) headers.set('X-Edge-Authorize', '1')
  return { method: 'POST', headers, body: JSON.stringify({ password }) }
}

// HEAD responses have no JSON body.
const downloadErrors: Record<number, string> = {
  401: '请重新登录后下载',
  403: '没有下载权限，请重新验证',
  404: '文件或链接不存在',
  410: '链接已过期或原文件已变更',
  412: '文件已变化，请重新下载',
}

async function request(url: URL, signal: AbortSignal, init: RequestInit) {
  const response = await fetch(url, { ...init, signal, redirect: 'error', cache: 'no-store' })
  if (response.ok) return response
  const { status } = response
  const problem = await response.json().catch(() => null)
  const message = problem?.error || downloadErrors[status] || '下载失败 (' + status + ')'
  throw Object.assign(new Error(message), { status })
}

// Count decoded bytes as well as checking headers. An interrupted or oversized
// response must never become a resumable part, even if its headers were valid.
async function readBody(
  response: Response,
  length: number,
  signal: AbortSignal,
  progress: Runtime['progress'],
) {
  if (!response.body) {
    if (!length) return new Blob()
    throw new TypeError('没有收到文件内容，请重试')
  }
  let received = 0
  const stream = response.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform(chunk, controller) {
        received += chunk.byteLength
        if (received > length) throw new Error('文件大小已变化，请刷新后重试')
        progress(received)
        controller.enqueue(chunk)
      },
    }),
    { signal },
  )
  const data = await new Response(stream).blob()
  if (data.size !== length) throw Object.assign(new Error('下载不完整，请重试'), { status: 0 })
  return data
}

async function openRanges(
  target: URL,
  state: DownloadState,
  size: number,
  password: string | undefined,
  parent: AbortSignal,
) {
  // All lanes share the same grant. Late 403s for an earlier cookie join
  // the refresh already started by the first lane.
  async function authorize(signal: AbortSignal) {
    if (password === undefined) throw new Error('请重新输入分享密码')
    const response = await request(target, signal, post(password, true))
    await response.body?.cancel()
  }
  let grant: Promise<void> | undefined
  if (state.protected) {
    grant = retry(parent, () => authorize(parent))
    await grant
  }
  async function fetchFile(signal: AbortSignal, version?: string, range?: string) {
    const headers = new Headers()
    if (version) headers.set('X-Edge-Version', version)
    if (range) headers.set('Range', 'bytes=' + range)
    const send = () => request(target, signal, { method: range ? 'GET' : 'HEAD', headers })
    const previous = grant
    await previous
    try {
      return await send()
    } catch (error) {
      if (!previous || (error as { status?: number })?.status !== 403) throw error
      if (grant === previous) grant = retry(signal, () => authorize(signal))
      await grant
      return send()
    }
  }

  const head = await retry(parent, () => fetchFile(parent, state.session?.version))
  const version = head.headers.get('X-Edge-Version')
  if (
    head.status !== 200 ||
    !version ||
    head.headers.get('Accept-Ranges') !== 'bytes' ||
    head.headers.get('Content-Length') !== String(size)
  ) {
    throw new Error('文件已变化或不支持分段下载，请刷新后重试')
  }
  if (state.session && state.session.version !== version)
    throw Object.assign(new Error(downloadErrors[412]), { status: 412 })

  const length = (i: number) => Math.min(partSize, size - i * partSize)
  const read = async (i: number, signal: AbortSignal, progress: Runtime['progress']) => {
    const start = i * partSize
    const range = start + '-' + (start + length(i) - 1)
    const response = await fetchFile(signal, version, range)
    const { headers } = response
    if (
      response.status !== 206 ||
      headers.get('X-Edge-Version') !== version ||
      headers.get('Content-Range') !== 'bytes ' + range + '/' + size ||
      headers.get('Content-Length') !== String(length(i))
    ) {
      await response.body?.cancel()
      throw new Error('文件版本或分段范围不一致，请重新下载')
    }
    return readBody(response, length(i), signal, progress)
  }
  return { version, length, read }
}

async function ranges(
  state: DownloadState,
  source: Awaited<ReturnType<typeof openRanges>>,
  size: number,
  rt: Runtime,
  handle: FileSystemFileHandle | undefined,
  space: number,
) {
  const { version, length, read } = source
  const session = (state.session ??= { key: crypto.randomUUID() + ':' + version, version, loaded: 0 })
  const stored = await cache.list(session.key).catch(() => undefined)
  const missing: number[] = []
  const count = Math.ceil(size / partSize)
  session.loaded = 0
  for (let i = 0; i < count; i++) {
    if (stored?.has(i)) session.loaded += length(i)
    else missing.push(i)
  }
  let loaded = session.loaded
  session.limited = !stored || space < size - loaded
  rt.progress(loaded)
  await rt.checkpoint()
  rt.signal.throwIfAborted()

  // Without enough quota for a second copy, write validated ranges straight
  // to their offsets. Only small files may accumulate in memory.
  const writer = (await handle?.createWritable())?.getWriter()
  const blobs: Blob[] = []
  async function write(i: number, data: Blob) {
    rt.signal.throwIfAborted()
    if (writer) await writer.write({ type: 'write', position: i * partSize, data })
    else blobs[i] = data
  }

  try {
    await rt.parallel(missing, async (i, signal) => {
      let partial = 0
      const progress = (bytes: number) => {
        loaded += bytes - partial
        partial = bytes
        rt.progress(loaded)
      }
      const data = await retry(signal, async () => {
        progress(0)
        return read(i, signal, progress)
      })
      signal.throwIfAborted()
      if (!session.limited && stored) {
        try {
          await cache.put(session.key, i, data)
        } catch {
          // Quota estimates are approximate and can change during a download.
          session.limited = true
          await rt.checkpoint()
          return write(i, data)
        }
        stored.add(i)
        session.loaded += data.size
        await rt.checkpoint()
        return
      }
      await write(i, data)
    })

    // Read one committed Blob at a time, in order. Uncached parts are
    // already in place. A cancelled merge never commits the target file.
    for (let i = 0; i < count; i++) {
      if (!stored?.has(i)) continue
      rt.signal.throwIfAborted()
      const data = await cache.read(session.key, i, length(i)).catch(async (error) => {
        session.loaded -= length(i)
        await rt.checkpoint()
        throw error
      })
      await write(i, data)
    }
    rt.signal.throwIfAborted()
    if (writer) await writer.close()
    else {
      const file = new Blob(blobs)
      if (file.size !== size) throw new Error('下载不完整，请重试')
      return file
    }
  } catch (error) {
    await writer?.abort().catch(() => {})
    throw error
  }
}

export async function receive(
  state: DownloadState,
  name: string,
  size: number,
  password: string | undefined,
  destination: ReturnType<typeof chooseDestination>,
  rt: Runtime,
): Promise<{ browserManaged: boolean }> {
  const target = new URL(state.url, location.origin)
  if (target.origin !== location.origin || target.protocol !== location.protocol)
    throw new Error('下载地址不属于当前云盘')
  if (!Number.isSafeInteger(size) || size < 0) throw new Error('无法确定文件大小，请刷新后重试')
  if (state.protected && password === undefined) throw new Error('请重新输入分享密码')
  const chosen = await destination
  if (chosen === null) throw new DOMException('已取消保存', 'AbortError')
  rt.signal.throwIfAborted()

  if (size <= partSize) {
    await rt.parallel([0], async (_, signal) => {
      const data = await retry(signal, async () => {
        rt.progress(0)
        const response = await request(target, signal, password === undefined ? {} : post(password))
        if (response.status !== 200) {
          await response.body?.cancel()
          throw new Error('下载响应异常，请重试')
        }
        return readBody(response, size, signal, rt.progress)
      })
      signal.throwIfAborted()
      saveBlob(data, name)
    })
    return { browserManaged: false }
  }

  const space = await availableSpace()
  const temp = !chosen && size > memoryLimit && space >= size ? await temporaryFile() : undefined
  const handle = chosen ?? temp?.handle
  try {
    rt.signal.throwIfAborted()
    if (!handle && size > memoryLimit) {
      nativeDownload(target.href, name, password)
      await abandonDownload(state)
      return { browserManaged: true }
    }
    const source = await openRanges(target, state, size, password, rt.signal)
    const data = await ranges(state, source, size, rt, handle, space - (temp ? size : 0))
    const file = data ?? (await temp?.handle.getFile())
    if (file) {
      rt.signal.throwIfAborted()
      saveBlob(file, name, temp?.remove)
    }
    await abandonDownload(state)
    return { browserManaged: false }
  } catch (error) {
    await temp?.remove()
    // A replaced object cannot resume against any of the previous bytes.
    // Stop this attempt and let an explicit retry start from scratch.
    if ((error as { status?: number })?.status === 412) await abandonDownload(state)
    throw error
  }
}
