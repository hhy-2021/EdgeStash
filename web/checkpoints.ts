import { abandonDownload, type DownloadState } from './save'
import type { UploadState } from './upload'

export type Source = { kind: 'upload'; state: UploadState } | { kind: 'download'; state: DownloadState }

export type RecordData = {
  id: string
  owner: string
  name: string
  total: number
  source: Source
  updated: number
}

let database: Promise<IDBDatabase> | undefined
function open() {
  return (database ??= new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open('edgestash-queue', 1)
    request.onupgradeneeded = () => request.result.createObjectStore('tasks', { keyPath: 'id' })
    request.onerror = () => reject(request.error)
    request.onsuccess = () => resolve(request.result)
  }))
}

async function transact<T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>) {
  const db = await open()
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction('tasks', mode)
    const request = run(tx.objectStore('tasks'))
    tx.oncomplete = () => resolve(request.result)
    tx.onabort = () => reject(tx.error)
  })
}

export function save(record: RecordData) {
  // Only structured metadata crosses this boundary. Keep the File, password
  // and destination handle on the in-memory job, never on its source.
  return transact('readwrite', (store) => store.put(record))
}

export function forget(id: string) {
  return transact('readwrite', (store) => store.delete(id))
}

export function lookup(id: string): Promise<RecordData | undefined> {
  return transact('readonly', (store) => store.get(id))
}

export async function exclusive<T>(id: string, run: () => Promise<T>) {
  if (!navigator.locks) return run()
  return navigator.locks.request('edgestash:' + id, { ifAvailable: true }, async (lock) => {
    if (!lock) throw new Error('此任务正在其他标签页中传输')
    return run()
  })
}

export async function restore(owner: string) {
  const list: RecordData[] = await transact('readonly', (store) => store.getAll())
  const cutoff = Date.now() - 6 * 86400_000
  const jobs: RecordData[] = []
  for (const item of list) {
    if (item.updated < cutoff) {
      void exclusive(item.id, async () => {
        const latest = await lookup(item.id)
        if (!latest || latest.updated >= cutoff) return
        if (latest.source.kind === 'download') await abandonDownload(latest.source.state)
        await forget(item.id)
      }).catch(() => {})
      continue
    }
    if (item.owner !== owner) continue
    const source = item.source
    if (source.kind === 'download') {
      const url = source.state.url
      if (
        owner.startsWith('share:')
          ? url !== '/api/v1/shares/' + owner.slice(6) + '/download'
          : !url.startsWith('/api/v1/download?')
      )
        continue
    } else if (source.kind !== 'upload' || owner.startsWith('share:')) continue
    jobs.push(item)
  }
  return jobs.sort((a, b) => a.updated - b.updated)
}
