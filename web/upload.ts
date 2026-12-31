import { retry, type Runtime } from './engine'

const multipart = '/api/v1/uploads'
const mib = 1024 * 1024

type Session = {
  uploadId: string
  partSize: number
  parts: Record<number, { etag: string; digest: string }>
}
export type UploadState = { path: string; session?: Session }
export class UploadMismatch extends Error {}

// File identity only survives an in-page pause. Never trust a new File based
// solely on the name, size or lastModified recorded in the saved job.
const verified = new WeakMap<Session, File>()

export function uploadedBytes({ session }: UploadState, total: number) {
  if (!session) return 0
  const { parts, partSize } = session
  return Object.keys(parts).reduce(
    (sum, n) => sum + Math.min(partSize, total - (Number(n) - 1) * partSize),
    0,
  )
}

export async function abandonUpload(state: UploadState) {
  if (!state.session) return
  const query = new URLSearchParams({ path: state.path, uploadId: state.session.uploadId })
  delete state.session
  // Explicit cancellation only. Never reuse the job's aborted signal.
  await fetch(multipart + '?' + query, { method: 'DELETE', keepalive: true }).catch(() => {})
}

function problem(status: number, message?: string) {
  return Object.assign(new Error(message || '上传失败 (' + status + ')'), { status })
}

function put<T>(url: string, body: Blob, signal: AbortSignal, progress: Runtime['progress']) {
  return new Promise<T>((resolve, reject) => {
    signal.throwIfAborted()
    const xhr = new XMLHttpRequest()
    const abort = () => xhr.abort()
    xhr.upload.onprogress = (event) => progress(event.loaded)
    xhr.onload = () => {
      if (xhr.status >= 200 && xhr.status < 300 && xhr.response) resolve(xhr.response)
      else reject(problem(xhr.status, xhr.response?.error))
    }
    xhr.onerror = () => reject(new TypeError('网络中断，请检查连接后重试'))
    xhr.ontimeout = () => reject(problem(408, '上传超时，请重试'))
    xhr.onabort = () => reject(signal.reason)
    xhr.onloadend = () => signal.removeEventListener('abort', abort)
    xhr.open('PUT', url)
    xhr.responseType = 'json'
    xhr.timeout = 15 * 60_000
    signal.addEventListener('abort', abort, { once: true })
    xhr.send(body)
  })
}

async function post<T>(url: string, data: unknown, signal: AbortSignal): Promise<T> {
  const response = await fetch(url, {
    method: 'POST',
    signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(data),
  })
  const result = await response.json().catch(() => null)
  if (!response.ok || !result) throw problem(response.status, result?.error)
  return result
}

// A single slice can reach 90 MiB. Serialize the temporary ArrayBuffers
// across all jobs while leaving the network lanes free to send Blobs in parallel.
let digestQueue: Promise<unknown> = Promise.resolve()
function fingerprint(body: Blob, signal: AbortSignal) {
  const pending = digestQueue.then(async () => {
    signal.throwIfAborted()
    if (!crypto.subtle) return ''
    const bytes = await body.arrayBuffer()
    signal.throwIfAborted()
    const hash = await crypto.subtle.digest('SHA-256', bytes)
    return btoa(String.fromCharCode(...new Uint8Array(hash)))
  })
  digestQueue = pending.catch(() => {})
  return pending
}

async function sendParts(file: File, state: UploadState, rt: Runtime, verify: boolean) {
  const { path } = state
  if (!state.session) {
    // R2 accepts up to 10,000 equal-sized parts and a shorter final part.
    const partSize = Math.max(8, Math.ceil(file.size / (10_000 * mib))) * mib
    if (partSize > 90 * mib) throw new Error('文件过大，请分卷后上传')
    const { uploadId } = await post<{ uploadId: string }>(multipart, { path }, rt.signal)
    state.session = { uploadId, partSize, parts: {} }
    await rt.checkpoint()
  }
  const session = state.session
  const { uploadId, partSize, parts } = session
  const numbers = Array.from({ length: Math.ceil(file.size / partSize) }, (_, i) => i + 1)
  const slice = (n: number) => file.slice((n - 1) * partSize, n * partSize)

  if (verify || verified.get(session) !== file) {
    for (const n of numbers) {
      if (!parts[n]) continue
      rt.signal.throwIfAborted()
      // Without Web Crypto, re-send each unverifiable part instead of mixing files.
      if (!crypto.subtle || !parts[n].digest) delete parts[n]
      else if ((await fingerprint(slice(n), rt.signal)) !== parts[n].digest)
        throw new UploadMismatch('所选文件与已上传的内容不一致，请重新选择原文件')
    }
    verified.set(session, file)
  }

  let loaded = uploadedBytes(state, file.size)
  rt.progress(loaded)
  await rt.parallel(
    numbers.filter((n) => !parts[n]),
    async (n, signal) => {
      const body = slice(n)
      const digest = await fingerprint(body, signal)
      const query = new URLSearchParams({ path, uploadId, partNumber: String(n) })
      let sent = 0
      const progress = (bytes: number) => {
        loaded += bytes - sent
        sent = bytes
        rt.progress(loaded)
      }
      // Only PUT of the same numbered part is safe to repeat automatically.
      const part = await retry(signal, () => {
        progress(0)
        return put<{ partNumber: number; etag: string }>(multipart + '?' + query, body, signal, progress)
      })
      if (part.partNumber !== n || !part.etag) throw new Error('返回的分片信息无效，请重试')
      parts[n] = { etag: part.etag, digest }
      progress(body.size)
      await rt.checkpoint()
    },
  )
  rt.signal.throwIfAborted()
  const ordered = numbers.map((partNumber) => ({ partNumber, etag: parts[partNumber].etag }))
  await post(multipart + '/complete', { path, uploadId, parts: ordered }, rt.signal)
}

export async function send(file: File, state: UploadState, rt: Runtime, verify = false) {
  rt.signal.throwIfAborted()
  try {
    if (file.size <= 16 * mib) {
      const url = '/api/v1/files?' + new URLSearchParams({ path: state.path })
      await rt.parallel([0], async (_, signal) => {
        await put(url, file, signal, rt.progress)
      })
    } else {
      await sendParts(file, state, rt, verify)
    }
  } catch (error) {
    if (error instanceof Error && 'status' in error) {
      if (error.status === 404 && state.session) {
        delete state.session
        await rt.checkpoint()
        throw new Error('上传已结束或过期，请检查目标文件夹，重试将从头上传')
      }
      // A lost response may have followed a successful commit. Never assume
      // an existing object at this path belongs to this job.
      if (error.status === 409) throw new Error(error.message + '，请检查目标文件夹')
    }
    throw error
  }
}
