import { useEffect, useState, useRef } from 'react'
import {
  Download,
  Share2,
  Link2,
  FolderInput,
  PenLine,
  Trash2,
  Ellipsis,
  FolderPlus,
  CloudUpload,
  RefreshCw,
  ChevronRight,
  LayoutGrid,
  List as ListIcon,
  Search,
  ArrowDown,
  ArrowUp,
  X,
} from 'lucide-react'
import { api, query, message, size, stamp, FileIcon, type Entry, type List } from './ui'
import { Actions, type Action } from './Actions'

type Props = {
  folder: string
  navigate: (folder: string) => void
  version: number
  refresh: () => void
  download: (file: Entry) => void
  upload: (files: File[]) => void
}
function Menu({
  entry,
  close,
  open,
  download,
}: {
  entry: Entry
  close: () => void
  open: (a: Action) => void
  download: (entry: Entry) => void
}) {
  const file = entry.kind === 'file'
  return (
    <div className="menu" onClick={close}>
      {file && (
        <>
          <button onClick={() => download(entry)}>
            <Download />
            下载
          </button>
          <button onClick={() => open({ mode: 'share', entry })}>
            <Share2 />
            分享
          </button>
          <button onClick={() => open({ mode: 'direct', entry })}>
            <Link2 />
            获取直链
          </button>
          <hr />
        </>
      )}
      <button onClick={() => open({ mode: 'rename', entry })}>
        <PenLine />
        重命名
      </button>
      <button onClick={() => open({ mode: 'move', entry })}>
        <FolderInput />
        移动到
      </button>
      <button className="danger-text" onClick={() => open({ mode: 'delete', entry })}>
        <Trash2 />
        删除
      </button>
    </div>
  )
}

export default function Files({ folder, navigate, version, refresh, download, upload }: Props) {
  const [items, setItems] = useState<Entry[]>([])
  const [paging, next] = useState({ version, cursor: '' })
  const cursor = paging.version === version ? paging.cursor : ''
  const [more, setMore] = useState(false)
  const [error, fail] = useState('')
  const [loading, load] = useState(true)
  const [search, filter] = useState('')
  const [action, open] = useState<Action>()
  const [menu, show] = useState<{ path: string; above: boolean }>()
  const [grid, view] = useState(() => localStorage.getItem('view') === 'grid')
  const [order, sort] = useState<{ by: 'name' | 'modified' | 'size'; reverse: boolean }>({
    by: 'name',
    reverse: false,
  })
  const [drag, setDrag] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const page = useRef('')
  const depth = useRef(0)
  useEffect(() => {
    let active = true
    load(true)
    fail('')
    api<List>('/files' + query({ path: folder, cursor }))
      .then((result) => {
        if (!active) return
        setItems((prev) => (cursor ? [...prev, ...result.items] : result.items))
        page.current = result.cursor || ''
        setMore(!!result.cursor)
      })
      .catch((e) => {
        if (active) fail(message(e))
      })
      .finally(() => {
        if (active) load(false)
      })
    return () => {
      active = false
    }
  }, [folder, cursor, version])

  useEffect(() => {
    function dismiss(e: Event) {
      if (!(e.target as HTMLElement).closest('.options')) show(undefined)
    }
    function escape(e: KeyboardEvent) {
      if (e.key === 'Escape') show(undefined)
    }
    document.addEventListener('pointerdown', dismiss)
    document.addEventListener('keydown', escape)
    return () => {
      document.removeEventListener('pointerdown', dismiss)
      document.removeEventListener('keydown', escape)
    }
  }, [])
  const visible = items
    .filter((item) => item.name.toLowerCase().includes(search.trim().toLowerCase()))
    .sort((a, b) => {
      if (a.kind !== b.kind) return a.kind === 'folder' ? -1 : 1
      const cmp =
        order.by === 'name'
          ? a.name.localeCompare(b.name, 'zh-CN', { numeric: true })
          : (a[order.by] || 0) - (b[order.by] || 0)
      return order.reverse ? -cmp : cmp
    })
  const parts = folder ? folder.split('/') : []
  function column(by: typeof order.by, label: string) {
    return (
      <button onClick={() => sort({ by, reverse: by === order.by ? !order.reverse : by !== 'name' })}>
        {label}
        {by === order.by && (order.reverse ? <ArrowDown /> : <ArrowUp />)}
      </button>
    )
  }
  function pick() {
    input.current?.click()
  }
  return (
    <div
      className="files"
      onDragOver={(e) => e.preventDefault()}
      onDragEnter={(e) => {
        e.preventDefault()
        if (e.dataTransfer.types.includes('Files') && ++depth.current > 0) setDrag(true)
      }}
      onDragLeave={() => {
        if (--depth.current <= 0) {
          depth.current = 0
          setDrag(false)
        }
      }}
      onDrop={(e) => {
        e.preventDefault()
        setDrag(false)
        depth.current = 0
        const files = Array.from(e.dataTransfer.files)
        if (files.length) upload(files)
      }}
    >
      <input
        hidden
        type="file"
        multiple
        ref={input}
        onChange={(e) => {
          if (e.target.files?.length) upload(Array.from(e.target.files))
          e.target.value = ''
        }}
      />
      <div className="toolbar">
        <h1>全部文件</h1>
        <div className="actions">
          <button className="secondary" onClick={() => open({ mode: 'mkdir' })}>
            <FolderPlus />
            新建文件夹
          </button>
          <button className="primary" onClick={pick}>
            <CloudUpload />
            上传文件
          </button>
        </div>
      </div>
      <div className="controls">
        <div className="search">
          <Search />
          <input
            type="search"
            value={search}
            placeholder={more ? '搜索已加载文件' : '搜索当前文件夹'}
            aria-label="搜索文件"
            onChange={(e) => filter(e.target.value)}
          />
        </div>
        <div className="actions">
          <button className="icon" aria-label="刷新" title="刷新" onClick={refresh}>
            <RefreshCw className={loading ? 'spin' : ''} />
          </button>
          <div className="switch">
            {[ListIcon, LayoutGrid].map((Icon, i) => (
              <button
                key={i}
                className="icon"
                aria-label={i ? '网格视图' : '列表视图'}
                title={i ? '网格视图' : '列表视图'}
                aria-pressed={grid === !!i}
                onClick={() => {
                  view(!!i)
                  localStorage.setItem('view', i ? 'grid' : 'list')
                }}
              >
                <Icon />
              </button>
            ))}
          </div>
        </div>
      </div>
      {folder && (
        <div className="breadcrumbs">
          <button onClick={() => navigate('')}>全部文件</button>
          {parts.map((part, i) => (
            <span key={i}>
              <ChevronRight />
              <button
                disabled={i === parts.length - 1}
                onClick={() => navigate(parts.slice(0, i + 1).join('/'))}
              >
                {part}
              </button>
            </span>
          ))}
        </div>
      )}
      {error && (
        <p className="error">
          {error}{' '}
          <button className="ghost" onClick={refresh}>
            重新加载
          </button>
        </p>
      )}
      {!loading && !error && !visible.length && (
        <div className="empty">
          <img src="/folder.svg" alt="" />
          {search ? (
            <>
              <h2>没有找到匹配的文件</h2>
              <button className="ghost" onClick={() => filter('')}>
                <X />
                清除搜索
              </button>
            </>
          ) : (
            <>
              <h2>这里还没有文件</h2>
              <p>
                拖放文件到这里，或
                <button className="text-link" onClick={pick}>
                  选择文件上传
                </button>
              </p>
            </>
          )}
        </div>
      )}
      {visible.length > 0 && (
        <>
          {!grid && (
            <div className="row columns">
              {column('name', '文件名')}
              {column('size', '大小')}
              {column('modified', '修改时间')}
              <span>操作</span>
            </div>
          )}
          <div className={grid ? 'grid' : 'list'}>
            {visible.map((entry) => {
              const file = entry.kind === 'file'
              const expanded = menu?.path === entry.path
              return (
                <div
                  className={'row entry' + (expanded ? ' expanded' : '')}
                  key={entry.kind + entry.path}
                >
                  <button
                    className="entry-name"
                    title={entry.name}
                    onClick={() => (file ? open({ mode: 'preview', entry }) : navigate(entry.path))}
                  >
                    <FileIcon name={entry.name} folder={!file} />
                    <span>{entry.name}</span>
                  </button>
                  <span className="bytes">{file ? size(entry.size) : '—'}</span>
                  <span className="date">{stamp(entry.modified)}</span>
                  <div className="actions row-actions">
                    {file && (
                      <>
                        <button
                          className="icon"
                          title="下载"
                          aria-label="下载"
                          onClick={() => download(entry)}
                        >
                          <Download />
                        </button>
                        <button
                          className="icon"
                          title="分享"
                          aria-label="分享"
                          onClick={() => open({ mode: 'share', entry })}
                        >
                          <Share2 />
                        </button>
                        <button
                          className="icon"
                          title="获取直链"
                          aria-label="获取直链"
                          onClick={() => open({ mode: 'direct', entry })}
                        >
                          <Link2 />
                        </button>
                      </>
                    )}
                    <div className={'options' + (menu?.above ? ' above' : '')}>
                      <button
                        className="icon"
                        aria-expanded={expanded}
                        aria-label={'更多操作 ' + entry.name}
                        title="更多操作"
                        onClick={(e) => {
                          const rect = e.currentTarget.getBoundingClientRect()
                          show(
                            expanded
                              ? undefined
                              : {
                                  path: entry.path,
                                  above: rect.top > 270 && rect.bottom > innerHeight - 270,
                                },
                          )
                        }}
                      >
                        <Ellipsis />
                      </button>
                      {expanded && (
                        <Menu
                          entry={entry}
                          close={() => show(undefined)}
                          open={open}
                          download={download}
                        />
                      )}
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        </>
      )}
      {loading ? (
        <div className="pagination">正在加载…</div>
      ) : (
        more && (
          <button
            className="secondary pagination"
            onClick={() => next({ version, cursor: page.current })}
          >
            加载更多
          </button>
        )
      )}
      {action && (
        <Actions
          key={action.mode}
          {...{ folder, action, refresh, download, open }}
          close={() => open(undefined)}
        />
      )}
      {drag && (
        <div className="drop">
          <CloudUpload />
          松开鼠标，上传到{folder || '全部文件'}
        </div>
      )}
    </div>
  )
}
