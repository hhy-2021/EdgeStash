import { useEffect, useRef, useState, type ReactNode, type FormEvent } from 'react'
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  File,
  FileArchive,
  FileCode2,
  FileImage,
  FileText,
  Film,
  FolderClosed,
  Music,
  Sheet,
  X,
} from 'lucide-react'

export type User = { role: 'admin' | 'user'; email?: string; uid?: string }
export type Entry = {
  kind: 'file' | 'folder'
  name: string
  path: string
  size: number
  modified: number | null
}
export type List = { items: Entry[]; cursor: string | null }
export const base = '/api/v1'
export const query = (params: Record<string, string>) => '?' + new URLSearchParams(params)
export const join = (parent: string, name: string) => (parent ? parent + '/' + name : name)
export function message(e: unknown) {
  return e instanceof Error ? e.message : '网络连接错误，请重试'
}
export async function api<T = unknown>(url: string, method = 'GET', body?: unknown): Promise<T> {
  const response = await fetch(base + url, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  })
  const result = await response.json().catch(() => null)
  if (response.status === 401 && url !== '/login') window.dispatchEvent(new Event('signed-out'))
  if (!response.ok || !result) throw new Error(result?.error || '服务暂时不可用，请稍后重试')
  return result
}
export function size(bytes: number) {
  if (bytes < 1024) return bytes + ' B'
  const n = Math.min(4, Math.floor(Math.log(bytes) / Math.log(1024)))
  return Number((bytes / 1024 ** n).toFixed(1)) + ' ' + ['B', 'KB', 'MB', 'GB', 'TB'][n]
}
export function stamp(time: number | null) {
  if (!time) return '—'
  const date = new Date(time)
  return date.toLocaleDateString('sv-SE') + ' ' + date.toTimeString().slice(0, 5)
}
export function Brand() {
  return (
    <div className="brand">
      <img src="/mark.svg" alt="" />
      EdgeStash
    </div>
  )
}

export function Password({
  label = '密码',
  placeholder = '请输入密码',
  optional = false,
  min = 1,
  auto = false,
  fresh = false,
}: {
  label?: string
  placeholder?: string
  optional?: boolean
  min?: number
  auto?: boolean
  fresh?: boolean
}) {
  const [visible, set] = useState(false)
  return (
    <label className="field">
      {label}
      <div className="input-wrap">
        <input
          type={visible ? 'text' : 'password'}
          required={!optional}
          autoFocus={auto}
          name="password"
          minLength={min}
          maxLength={fresh ? 256 : undefined}
          placeholder={placeholder}
          autoComplete={fresh ? 'new-password' : 'current-password'}
        />
        <button
          type="button"
          className="icon"
          aria-label={visible ? '隐藏密码' : '显示密码'}
          onClick={() => set(!visible)}
        >
          {visible ? <EyeOff /> : <Eye />}
        </button>
      </div>
    </label>
  )
}

export function Expiry({ initial = '1d' }: { initial?: string }) {
  return (
    <label className="field">
      有效期
      <select name="expiresIn" defaultValue={initial}>
        <option value="1h">1 小时</option>
        <option value="1d">1 天</option>
        <option value="1m">30 天</option>
        <option value="permanent">永久有效</option>
      </select>
    </label>
  )
}

export function Form({
  children,
  submit,
  label,
  danger = false,
}: {
  children: ReactNode
  submit: (data: FormData) => Promise<void>
  label: ReactNode
  danger?: boolean
}) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function send(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      await submit(new FormData(e.currentTarget))
    } catch (e) {
      setError(message(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <form onSubmit={send}>
      {children}
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <button disabled={busy} className={danger ? 'destructive' : 'primary'} type="submit">
        {busy ? '处理中…' : label}
      </button>
    </form>
  )
}

export function Modal({
  title,
  close,
  wide,
  children,
}: {
  title: string
  close: () => void
  wide?: boolean
  children: ReactNode
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const elem = ref.current!
    elem.showModal()
    return () => elem.close()
  }, [])
  return (
    <dialog
      ref={ref}
      aria-label={title}
      className={wide ? 'wide' : ''}
      onCancel={close}
      onClick={(e) => {
        if (e.target === e.currentTarget) close()
      }}
    >
      <div className="dialog-content">
        <div className="dialog-head">
          <h2 title={title}>{title}</h2>
          <button type="button" className="icon" aria-label="关闭" onClick={close}>
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  )
}

export function CopyButton({ value, compact = false }: { value: string; compact?: boolean }) {
  const [done, setDone] = useState(false)
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setDone(true)
      setTimeout(() => setDone(false), 2000)
    } catch {
      window.prompt('请手动复制', value)
    }
  }
  return (
    <button
      type="button"
      className={compact ? 'icon' : 'primary'}
      onClick={copy}
      aria-label={done ? '已复制' : '复制'}
      title={done ? '已复制' : '复制'}
    >
      {done ? <Check /> : <Copy />}
      {!compact && (done ? '已复制' : '复制')}
    </button>
  )
}

export function Result({ value, hint }: { value: string; hint: string }) {
  return (
    <div className="result">
      <p>{hint}</p>
      <textarea readOnly value={value} onFocus={(e) => e.target.select()} />
      <CopyButton value={value} />
    </div>
  )
}

const types: [RegExp, typeof File, string][] = [
  [/\.(png|webp|gif|jpe?g|ico|svg|avif|bmp)$/i, FileImage, 'green'],
  [/\.(mp4|mov|avi|webm|mkv)$/i, Film, 'purple'],
  [/\.(mp3|m4a|flac|aac|ogg|wav)$/i, Music, 'purple'],
  [/\.(zip|rar|7z|tar|gz)$/i, FileArchive, 'gold'],
  [/\.(js|jsx|json|py|html|xml|ts|css|yml|cpp|java|go)$/i, FileCode2, 'slate'],
  [/\.(pdf|pptx?)$/i, FileText, 'red'],
  [/\.(xlsx?|csv)$/i, Sheet, 'green'],
  [/\.(docx?|md|txt|rtf)$/i, FileText, 'blue'],
]
export function FileIcon({ name, folder = false }: { name: string; folder?: boolean }) {
  if (folder) return <FolderClosed className="folder-icon" strokeWidth={1.3} />
  const [, Icon, color] = types.find(([pattern]) => pattern.test(name)) ?? [null, File, 'slate']
  return (
    <span className={'file-icon ' + color}>
      <Icon strokeWidth={1.75} />
    </span>
  )
}
