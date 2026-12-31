// Keep file bytes separate from the queue. Each key is scoped to one job
// and one immutable object version, so retries can't mix different files.
let connection: Promise<IDBDatabase> | undefined

function open() {
  return (connection ??= new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('edgestash-downloads', 1)
    request.onupgradeneeded = () => {
      request.result.createObjectStore('parts')
      request.result.createObjectStore('updated')
    }
    request.onerror = () => reject(request.error)
    request.onsuccess = () => resolve(request.result)
  }))
}

async function transaction<T>(
  mode: IDBTransactionMode,
  run: (parts: IDBObjectStore, updated: IDBObjectStore) => IDBRequest<T>,
) {
  const db = await open()
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction(['parts', 'updated'], mode)
    const request = run(tx.objectStore('parts'), tx.objectStore('updated'))
    // The request can succeed even if the transaction subsequently aborts.
    tx.oncomplete = () => resolve(request.result)
    tx.onabort = () => reject(tx.error)
  })
}

function range(key: string) {
  return IDBKeyRange.bound([key, 0], [key, Number.MAX_SAFE_INTEGER])
}

export async function list(key: string) {
  const keys = await transaction('readwrite', (parts, updated) => {
    updated.put(Date.now(), key)
    return parts.getAllKeys(range(key))
  })
  return new Set(keys.map((item) => (item as [string, number])[1]))
}

export function put(key: string, index: number, data: Blob) {
  return transaction('readwrite', (parts, updated) => {
    updated.put(Date.now(), key)
    return parts.put(data, [key, index])
  })
}

export async function read(key: string, index: number, length: number) {
  const blob = await transaction('readonly', (parts) => parts.get([key, index]))
  if (blob instanceof Blob && blob.size === length) return blob
  await transaction('readwrite', (parts) => parts.delete([key, index]))
  throw new Error('本地下载分片已失效，请重试补全缺失部分')
}

export function remove(key: string) {
  return transaction('readwrite', (parts, updated) => {
    updated.delete(key)
    return parts.delete(range(key))
  })
}

// Also collect orphaned data if a tab closed before clearing its queue.
// The queue itself expires after six days.
export function sweep() {
  const cutoff = Date.now() - 7 * 86_400_000
  return transaction('readwrite', (parts, updated) => {
    const request = updated.openCursor()
    request.onsuccess = () => {
      const cursor = request.result
      if (!cursor) return
      if (cursor.value < cutoff) {
        parts.delete(range(String(cursor.key)))
        cursor.delete()
      }
      cursor.continue()
    }
    return request
  })
}
