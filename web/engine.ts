import type { LaneMode } from '../shared/transfers'

export type Runtime = {
  id: string
  signal: AbortSignal
  progress: (absoluteLoaded: number) => void
  checkpoint: () => Promise<void>
  parallel: (
    indices: number[],
    work: (index: number, signal: AbortSignal) => Promise<void>,
    maxLanes?: number,
  ) => Promise<void>
}

// Each pool is shared by all active files moving in one direction in this tab.
const onRetry = new WeakMap<AbortSignal, () => void>()

export async function retry<T>(signal: AbortSignal, attempt: () => Promise<T>): Promise<T> {
  for (let n = 0; ; n++) {
    signal.throwIfAborted()
    try {
      return await attempt()
    } catch (error) {
      signal.throwIfAborted()
      const code = (error as { status?: number } | null)?.status
      if (
        !(
          error instanceof TypeError ||
          code === 0 ||
          code === 408 ||
          code === 429 ||
          (code && code >= 500)
        ) ||
        n >= 3
      )
        throw error
      onRetry.get(signal)?.()
      await new Promise<void>((resolve, reject) => {
        const abort = () => {
          clearTimeout(timer)
          reject(signal.reason)
        }
        const timer = setTimeout(
          () => {
            signal.removeEventListener('abort', abort)
            resolve()
          },
          (600 + 300 * Math.random()) * 2 ** n,
        )
        signal.addEventListener('abort', abort, { once: true })
      })
    }
  }
}

type Connection = { saveData?: boolean; effectiveType?: string }
function ceiling() {
  const { connection, deviceMemory } = navigator as Navigator & {
    connection?: Connection
    deviceMemory?: number
  }
  if (connection?.saveData || connection?.effectiveType?.includes('2g')) return 1
  if (connection?.effectiveType === '3g' || (deviceMemory && deviceMemory <= 2)) return 2
  return (deviceMemory ?? 4) <= 4 ? 4 : 8
}

export class Pool {
  private mode: LaneMode = 'auto'
  private auto = 4
  private successes = 0
  private active = 0
  private waiting = new Set<() => void>()

  set(mode: LaneMode) {
    this.mode = mode
    this.wake()
  }
  private limit() {
    return this.mode === 'auto' ? Math.min(this.auto, ceiling()) : this.mode
  }
  private wake() {
    for (const next of this.waiting) {
      if (this.active >= this.limit()) break
      next()
    }
  }
  private acquire(signal: AbortSignal) {
    return new Promise<void>((resolve, reject) => {
      signal.throwIfAborted()
      const abort = () => {
        this.waiting.delete(take)
        reject(signal.reason)
      }
      const take = () => {
        this.waiting.delete(take)
        signal.removeEventListener('abort', abort)
        this.active++
        resolve()
      }
      this.waiting.add(take)
      signal.addEventListener('abort', abort, { once: true })
      this.wake()
    })
  }

  schedule(parent: AbortSignal, changed: (count: number) => void): Runtime['parallel'] {
    return async (indices, work, maxLanes = 8) => {
      parent.throwIfAborted()
      const group = new AbortController()
      const signal = group.signal
      const abort = () => group.abort(parent.reason)
      parent.addEventListener('abort', abort, { once: true })
      onRetry.set(signal, () => {
        this.auto = Math.max(1, Math.floor(this.auto / 2))
        this.successes = 0
      })
      let cursor = 0,
        active = 0
      const consume = async () => {
        try {
          while (cursor < indices.length) {
            // Only reserve an index after taking a slot. Otherwise large jobs
            // could hold slots in a different file while waiting to start.
            await this.acquire(signal)
            try {
              signal.throwIfAborted()
              if (cursor >= indices.length) return
              const index = indices[cursor++]
              changed(++active)
              try {
                await work(index, signal)
                if (++this.successes >= 8) {
                  this.auto = Math.min(8, this.auto + 1)
                  this.successes = 0
                }
              } finally {
                changed(--active)
              }
            } finally {
              this.active--
              this.wake()
            }
          }
        } catch (e) {
          group.abort(e)
        }
      }
      try {
        await Promise.all(
          Array.from({ length: Math.min(indices.length, 8, Math.max(1, maxLanes)) }, consume),
        )
        signal.throwIfAborted()
      } finally {
        onRetry.delete(signal)
        parent.removeEventListener('abort', abort)
      }
    }
  }
}
