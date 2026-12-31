import { useState, useEffect, lazy, Suspense } from 'react'
import { ChevronRight, Download, Link2, Share2, ArrowUp } from 'lucide-react'
import {
  api,
  base,
  query,
  Form,
  join,
  Modal,
  Password,
  Result,
  Expiry,
  message,
  FileIcon,
  type Entry,
  type List,
} from './ui'
const Preview = lazy(() => import('./Preview'))

const titles = {
  mkdir: '新建文件夹',
  rename: '重命名',
  move: '移动到',
  delete: '删除',
  preview: '预览',
  share: '创建分享链接',
  direct: '获取直链',
}
export type Action = { mode: 'mkdir' } | { mode: Exclude<keyof typeof titles, 'mkdir'>; entry: Entry }
type Props = {
  action: Action
  folder: string
  close: () => void
  refresh: () => void
  download: (entry: Entry) => void
  open: (a: Action) => void
}
function Destination({ value, set, entry }: { value: string; set: (v: string) => void; entry: Entry }) {
  const [children, save] = useState<Entry[]>()
  const [error, fail] = useState('')
  useEffect(() => {
    let active = true
    save(undefined)
    fail('')
    async function get() {
      const folders: Entry[] = []
      let cursor: string | null = null
      do {
        const page: List = await api('/files' + query({ path: value, cursor: cursor ?? '' }))
        if (!active) return
        folders.push(...page.items.filter((e) => e.kind === 'folder' && e.path !== entry.path))
        cursor = page.cursor
      } while (cursor)
      save(folders)
    }
    get().catch((e) => {
      if (active) fail(message(e))
    })
    return () => {
      active = false
    }
  }, [value, entry])
  return (
    <div className="destinations">
      <div className="destination-path">
        <button
          type="button"
          className="icon"
          aria-label="上一级"
          disabled={!value}
          onClick={() => set(value.split('/').slice(0, -1).join('/'))}
        >
          <ArrowUp />
        </button>
        全部文件 / {value}
      </div>
      {error ? (
        <p className="error">{error}</p>
      ) : !children ? (
        <p>正在读取…</p>
      ) : children.length ? (
        children.map((f) => (
          <button className="d-row" type="button" key={f.path} onClick={() => set(f.path)}>
            <FileIcon folder name={f.name} />
            <span>{f.name}</span>
            <ChevronRight />
          </button>
        ))
      ) : (
        <p>没有子文件夹</p>
      )}
    </div>
  )
}

export function Actions({ action, folder, close, refresh, download, open }: Props) {
  const { mode } = action
  const [link, setLink] = useState('')
  const [to, move] = useState(folder)
  const file = mode === 'mkdir' ? undefined : action.entry
  const title = mode === 'preview' ? action.entry.name : link ? '链接已创建' : titles[mode]
  async function submit(data: FormData) {
    if (mode === 'share' || mode === 'direct') {
      const result = await api<{ url: string }>(mode === 'share' ? '/shares' : '/direct', 'POST', {
        ...Object.fromEntries(data),
        path: action.entry.path,
      })
      setLink(result.url)
      return
    }
    const name = String(data.get('name') ?? '')
    if ((mode === 'rename' || mode === 'mkdir') && (!name.trim() || /[\\/]/.test(name)))
      throw new Error('名称不能为空或包含斜杠')
    if (mode === 'mkdir') await api('/folders', 'POST', { path: join(folder, name) })
    else {
      const { path, kind } = action.entry
      if (mode === 'delete') await api('/files' + query({ path, kind }), 'DELETE')
      else {
        const target = mode === 'move' ? join(to, action.entry.name) : join(folder, name)
        if (target === path) throw new Error('请选择不同的目录或名称')
        await api('/files', 'PATCH', { path, kind, to: target })
      }
    }
    close()
    refresh()
  }
  return (
    <Modal title={title} close={close} wide={mode === 'preview'}>
      {mode === 'preview' ? (
        <>
          <div className="preview">
            <Suspense fallback={<p>正在加载预览…</p>}>
              <Preview
                name={action.entry.name}
                size={action.entry.size}
                url={base + '/preview' + query({ path: action.entry.path })}
              />
            </Suspense>
          </div>
          <div className="preview-footer">
            <button className="secondary" onClick={() => open({ mode: 'direct', entry: action.entry })}>
              <Link2 />
              直链
            </button>
            <button className="secondary" onClick={() => open({ mode: 'share', entry: action.entry })}>
              <Share2 />
              分享
            </button>
            <button
              className="primary"
              onClick={() => {
                close()
                download(action.entry)
              }}
            >
              <Download />
              下载
            </button>
          </div>
        </>
      ) : link ? (
        <Result
          value={link}
          hint={
            mode === 'direct' ? '持有直链的人可以直接读取文件。' : '如果设置了密码，请另行告知收件人。'
          }
        />
      ) : (
        <Form
          label={
            mode === 'move'
              ? '移动到此处'
              : mode === 'rename'
                ? '保存'
                : mode === 'delete'
                  ? '确认删除'
                  : '创建'
          }
          danger={mode === 'delete'}
          submit={submit}
        >
          {file && mode !== 'rename' && (
            <div className="summary">
              <FileIcon name={file.name} folder={file.kind === 'folder'} />
              <strong>{file.name}</strong>
            </div>
          )}
          {(mode === 'mkdir' || mode === 'rename') && (
            <label className="field">
              {mode === 'mkdir' ? '文件夹名称' : '新名称'}
              <input
                autoFocus
                name="name"
                required
                defaultValue={file?.name ?? ''}
                onFocus={(e) => e.target.select()}
                placeholder="请输入名称"
              />
            </label>
          )}
          {mode === 'move' && <Destination value={to} set={move} entry={action.entry} />}
          {mode === 'delete' && (
            <p className="confirm">
              {file?.kind === 'folder' ? '文件夹中的所有内容都将被删除。' : ''}
              删除后无法恢复，已有链接也会失效。
            </p>
          )}
          {(mode === 'rename' || mode === 'move') && (
            <p className="hint">更改路径后，原分享链接和直链将失效。</p>
          )}
          {mode === 'share' && (
            <Password label="分享密码（可选）" placeholder="留空则无需密码" optional fresh />
          )}
          {mode === 'direct' && (
            <p className="hint">任何持有直链的人都可以直接读取文件，无需登录或输入密码。</p>
          )}
          {(mode === 'share' || mode === 'direct') && <Expiry />}
        </Form>
      )}
    </Modal>
  )
}
