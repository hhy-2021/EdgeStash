import { useEffect, useState } from 'react'
import { defaults, validSettings, type Settings } from '../shared/transfers'
import { Pool, type Runtime } from './engine'
import {
  abandonDownload,
  chooseDestination,
  cleanTemporaryFiles,
  downloadedBytes,
  receive,
} from './save'
import { abandonUpload, send, uploadedBytes, UploadMismatch } from './upload'
import { api } from './ui'
import * as db from './checkpoints'

export type Transfer = {
  id: string
  name: string
  direction: 'upload' | 'download'
  loaded: number
  total: number
  status: 'queued' | 'running' | 'paused' | 'done' | 'error' | 'cancelled'
  speed: number
  lanes: number
  error?: string
  needsFile?: boolean
  browserManaged?: boolean
  offline?: boolean
  localOnly?: boolean
  limited?: boolean
  checking?: boolean
}

type Job = {
  task: Transfer
  source?: db.Source
  controller?: AbortController
  file?: File
  password?: string
  destination?: ReturnType<typeof chooseDestination>
  updated?: number
  initial?: Promise<void>
  stop?: 'pause' | 'cancel' | 'offline'
  sample?: { time: number; bytes: number }
}

function failureMessage(error: unknown) {
  if (error instanceof TypeError) return '传输中断，请检查文件和网络连接后重试'
  if (error instanceof DOMException) {
    if (error.name === 'QuotaExceededError') return '本地可用空间不足，请清理后重试'
    if (error.name === 'NotAllowedError') return '无法保存，请检查文件访问权限'
  }
  return error instanceof Error ? error.message : '传输失败，请重试'
}

function confirmed(source: db.Source, total: number) {
  return source.kind === 'upload'
    ? uploadedBytes(source.state, total)
    : downloadedBytes(source.state, total)
}

function pendingTask(id: string, name: string, total: number, source: db.Source): Transfer {
  return {
    id,
    name,
    total,
    direction: source.kind,
    loaded: confirmed(source, total),
    speed: 0,
    lanes: 0,
    status: 'queued',
  }
}

class TransferQueue {
  private jobs = new Map<string, Job>()
  private pools = { upload: new Pool(), download: new Pool() }
  private closed = false
  private ready = false
  private restoring?: Promise<void>
  private sampleTimer = 0
  private lastRender = 0
  constructor(
    private owner: string,
    private update: (tasks: Transfer[]) => void,
    private uploaded: () => void,
  ) {}

  start(set: (settings: Settings) => void) {
    void cleanTemporaryFiles().catch(() => {})
    this.restoring = db
      .restore(this.owner)
      .then((items) => {
        if (this.closed) return
        for (const { id, name, total, source, updated } of items) {
          if (this.jobs.has(id)) continue
          const task = pendingTask(id, name, total, source)
          this.jobs.set(id, {
            source,
            updated,
            task: { ...task, status: 'paused', needsFile: source.kind === 'upload' },
          })
        }
        this.refresh()
      })
      .catch(() => {})
      .finally(() => {
        this.restoring = undefined
      })
    const release = () => {
      this.ready = true
      this.pump()
    }
    const fallback = window.setTimeout(release, 3000)
    void api<Settings>('/transfer-settings')
      .then((value) => {
        if (!this.closed && !this.ready && validSettings(value)) {
          this.configure(value)
          set(value)
        }
      })
      .catch(() => {})
      .finally(() => {
        clearTimeout(fallback)
        release()
      })
    window.addEventListener('offline', this.offline)
    window.addEventListener('online', this.online)
    return () => {
      this.closed = true
      clearTimeout(fallback)
      clearInterval(this.sampleTimer)
      window.removeEventListener('offline', this.offline)
      window.removeEventListener('online', this.online)
      for (const job of this.jobs.values()) {
        job.stop = 'pause'
        job.controller?.abort()
      }
      this.jobs.clear()
    }
  }

  configure(settings: Settings) {
    this.pools.upload.set(settings.upload)
    this.pools.download.set(settings.download)
  }

  private refresh() {
    if (this.closed) return
    this.lastRender = performance.now()
    this.update(Array.from(this.jobs.values(), (job) => job.task))
  }

  private sample = () => {
    const time = performance.now()
    for (const job of this.jobs.values()) {
      if (job.task.status !== 'running' || !job.sample) continue
      const { loaded, speed } = job.task
      const rate = Math.max(
        0,
        ((loaded - job.sample.bytes) * 1000) / Math.max(1, time - job.sample.time),
      )
      const next = speed ? speed * 0.55 + rate * 0.45 : rate
      job.sample = { time, bytes: loaded }
      job.task = { ...job.task, speed: next < 1 ? 0 : Math.round(next) }
    }
    this.refresh()
  }

  private pump() {
    if (this.closed) return
    let active = 0
    for (const job of this.jobs.values()) if (job.controller) active++
    if (this.ready)
      for (const job of this.jobs.values()) {
        if (active >= 3) break
        if (job.task.status !== 'queued' || !job.source || job.controller || job.stop) continue
        job.controller = new AbortController()
        job.task = { ...job.task, status: 'running' }
        job.sample = { time: performance.now(), bytes: job.task.loaded }
        active++
        void this.run(job, job.controller.signal)
      }
    if (active && !this.sampleTimer) this.sampleTimer = window.setInterval(this.sample, 500)
    if (!active && this.sampleTimer) {
      clearInterval(this.sampleTimer)
      this.sampleTimer = 0
    }
    this.refresh()
  }

  private async persist(job: Job) {
    if (!job.source) return
    const { id, name, total } = job.task
    const updated = Date.now()
    if (job.source.kind === 'download')
      job.task = { ...job.task, limited: job.source.state.session?.limited }
    try {
      await db.save({ id, name, total, source: job.source, owner: this.owner, updated })
      job.updated = updated
      if (job.task.localOnly) job.task = { ...job.task, localOnly: false }
    } catch {
      job.task = { ...job.task, localOnly: true }
    }
  }

  private async discard(job: Job) {
    const source = job.source
    if (source?.kind === 'upload') void abandonUpload(source.state).catch(() => {})
    if (source?.kind === 'download') await abandonDownload(source.state).catch(() => {})
    await db.forget(job.task.id).catch(() => {})
    delete job.source
    delete job.password
    delete job.destination
    delete job.file
    job.task = {
      ...job.task,
      status: 'cancelled',
      error: undefined,
      lanes: 0,
      speed: 0,
      needsFile: false,
    }
  }

  // A second tab may have saved more parts, or finished the task entirely.
  // Preserve the File verification result on an ordinary in-page resume.
  private async synchronize(job: Job) {
    if (job.initial) {
      await job.initial
      delete job.initial
    }
    if (!job.updated) return true
    const latest = await db.lookup(job.task.id)
    if (!latest || latest.owner !== this.owner) {
      this.jobs.delete(job.task.id)
      return false
    }
    if (latest.updated !== job.updated) {
      job.source = latest.source
      job.updated = latest.updated
    }
    return true
  }

  private async run(job: Job, signal: AbortSignal) {
    const { id, name, total, direction } = job.task
    try {
      await db.exclusive(id, async () => {
        if (!(await this.synchronize(job))) return
        const source = job.source!
        const rt: Runtime = {
          id,
          signal,
          checkpoint: () => this.persist(job),
          progress: (loaded) => {
            if (signal.aborted) return
            job.task = { ...job.task, loaded, checking: false }
            if (loaded === total || performance.now() - this.lastRender >= 90) this.refresh()
          },
          parallel: this.pools[direction].schedule(signal, (lanes) => {
            job.task = { ...job.task, lanes }
          }),
        }
        try {
          if (!job.updated) await this.persist(job)
          signal.throwIfAborted()
          let browserManaged = false
          if (source.kind === 'upload') await send(job.file!, source.state, rt)
          else
            ({ browserManaged } = await receive(
              source.state,
              name,
              total,
              job.password,
              job.destination!,
              rt,
            ))
          job.task = {
            ...job.task,
            status: 'done',
            loaded: browserManaged ? 0 : total,
            browserManaged,
            speed: 0,
            lanes: 0,
          }
          delete job.source
          delete job.file
          delete job.password
          delete job.destination
          await db.forget(id).catch(() => {})
        } catch (error) {
          const cancelledPicker =
            error instanceof DOMException && error.name === 'AbortError' && !signal.aborted
          if (job.stop === 'cancel' || (cancelledPicker && !confirmed(source, total))) {
            await this.discard(job)
            return
          }
          const paused = signal.aborted || cancelledPicker || !navigator.onLine
          job.controller?.abort()
          if (error instanceof UploadMismatch) delete job.file
          if (cancelledPicker) delete job.destination
          job.task = {
            ...job.task,
            status: paused ? 'paused' : 'error',
            speed: 0,
            lanes: 0,
            error: paused ? undefined : failureMessage(error),
            offline: job.stop === 'offline' || (!job.stop && !navigator.onLine),
            loaded: confirmed(source, total),
            needsFile: direction === 'upload' && !job.file,
          }
          await this.persist(job)
        }
      })
    } catch (error) {
      job.task = { ...job.task, status: 'error', error: failureMessage(error) }
    } finally {
      delete job.controller
      delete job.stop
      if (job.task.offline && navigator.onLine && job.task.status === 'paused') this.online()
      this.pump()
      if (this.jobs.has(id) && job.task.status === 'done' && direction === 'upload') this.uploaded()
    }
  }

  private enqueue(name: string, total: number, source: db.Source, options: Partial<Job>) {
    const id = crypto.randomUUID()
    const job: Job = { ...options, source, task: pendingTask(id, name, total, source) }
    this.jobs.set(id, job)
    // Preserve queued tasks too if several files are selected at once.
    job.initial = this.persist(job)
  }

  upload = (files: File[], folder: string) => {
    if (this.restoring) {
      void this.restoring.then(() => {
        if (!this.closed) this.upload(files, folder)
      })
      return
    }
    const prefix = folder.replace(/^\/+|\/+$/g, '')
    for (const file of files) {
      const path = prefix ? prefix + '/' + file.name : file.name
      const previous = Array.from(this.jobs.values()).find(
        (job) =>
          job.source?.kind === 'upload' &&
          job.source.state.path === path &&
          job.task.total === file.size &&
          job.task.needsFile &&
          !job.controller,
      )
      if (previous) this.resume(previous.task.id, file)
      else this.enqueue(file.name, file.size, { kind: 'upload', state: { path } }, { file })
    }
    this.pump()
  }

  download = (url: string, name: string, size: number, password?: string) => {
    const destination = chooseDestination(name, size)
    const start = () => {
      if (this.closed) return
      const previous = Array.from(this.jobs.values()).find(
        (job) =>
          job.source?.kind === 'download' &&
          job.source.state.url === url &&
          job.task.total === size &&
          ['paused', 'error'].includes(job.task.status),
      )
      if (previous) return this.resume(previous.task.id, undefined, password, destination)
      this.enqueue(
        name,
        size,
        { kind: 'download', state: { url, protected: password !== undefined } },
        { password, destination },
      )
      this.pump()
    }
    if (this.restoring) void this.restoring.then(start)
    else start()
  }

  pause = (id: string, offline = false) => {
    const job = this.jobs.get(id)
    if (!job || job.stop) return
    if (job.controller) {
      job.stop = offline ? 'offline' : 'pause'
      job.controller.abort()
    } else if (job.task.status === 'queued') {
      job.task = { ...job.task, status: 'paused', offline }
      this.refresh()
    }
  }

  resume = (id: string, file?: File, password?: string, destination?: Job['destination']) => {
    const job = this.jobs.get(id)
    if (!job?.source || job.controller || job.stop || !['paused', 'error'].includes(job.task.status))
      return
    if (job.source.kind === 'upload') {
      if (file) {
        if (file.name !== job.task.name || file.size !== job.task.total) {
          job.task = { ...job.task, status: 'error', error: '文件名或大小不符，请重新选择原文件' }
          this.refresh()
          return
        }
        job.file = file
        job.task = { ...job.task, checking: job.task.loaded > 0 }
      }
      if (!job.file) return
    } else {
      if (password !== undefined) job.password = password
      if (job.source.state.protected && !job.password) {
        job.task = { ...job.task, status: 'error', error: '请填写分享密码后继续' }
        this.refresh()
        return
      }
      if (destination) job.destination = destination
      else if (!job.destination || job.task.status === 'error')
        job.destination = chooseDestination(job.task.name, job.task.total)
    }
    job.task = { ...job.task, status: 'queued', needsFile: false, offline: false, error: undefined }
    this.pump()
  }

  cancel = async (id: string) => {
    const job = this.jobs.get(id)
    if (!job?.source || job.stop) return
    job.stop = 'cancel'
    if (job.controller) return job.controller.abort()
    try {
      await db.exclusive(id, async () => {
        if (!(await this.synchronize(job))) return
        await this.discard(job)
      })
    } catch (error) {
      job.task = { ...job.task, status: 'error', error: failureMessage(error) }
    } finally {
      delete job.stop
      this.refresh()
    }
  }

  clear = () => {
    for (const [id, job] of this.jobs) {
      if (job.task.status === 'done' || job.task.status === 'cancelled') this.jobs.delete(id)
    }
    this.refresh()
  }

  private offline = () => {
    for (const { task } of this.jobs.values()) this.pause(task.id, true)
  }
  private online = () => {
    for (const { task } of this.jobs.values()) if (task.offline) this.resume(task.id)
  }
}

export function useTransfers(onUploaded: () => void, owner: string) {
  const [tasks, setTasks] = useState<Transfer[]>([])
  const [settings, set] = useState(defaults)
  const [queue] = useState(() => new TransferQueue(owner, setTasks, onUploaded))
  useEffect(() => queue.start(set), [queue])
  async function configure(value: Settings) {
    const next = await api<Settings>('/admin/transfer-settings', 'PUT', value)
    queue.configure(next)
    set(next)
  }
  return {
    tasks,
    settings,
    configure,
    upload: queue.upload,
    download: queue.download,
    cancel: queue.cancel,
    resume: queue.resume,
    pause: queue.pause,
    clear: queue.clear,
    canClear: tasks.some((t) => t.status === 'done' || t.status === 'cancelled'),
  }
}
