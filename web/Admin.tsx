import { useEffect, useState } from 'react'
import {
  ChevronLeft,
  ChevronRight,
  Download,
  Eye,
  KeyRound,
  Link2,
  LockKeyhole,
  Plus,
  RefreshCw,
  UserRound,
  Users,
} from 'lucide-react'
import {
  api,
  base,
  CopyButton,
  Expiry,
  FileIcon,
  Form,
  message,
  Modal,
  Password,
  query,
  Result,
  size,
  stamp,
} from './ui'
import './admin.css'

export const pages = { links: '分享管理', users: '用户管理', agents: 'API 密钥' }
export type Section = keyof typeof pages
type User = { email: string; created: number }
type Agent = { id: string; name: string; scopes: string; created: number; expires: number | null }
type Link = {
  id: string
  path: string
  kind: 'share' | 'direct'
  protected: number
  size: number
  created: number
  expires: number | null
  views: number
  downloads: number
}
type Item = User | Agent | Link
type List = { items: Item[]; more: boolean }
type Stats = { links: number; views: number; downloads: number }
type Dialog = { type: 'new' } | { type: 'revoke'; item: Item } | { type: 'result'; key: string }

const sections = {
  links: {
    name: '链接',
    icon: Link2,
    columns: ['文件', '链接类型', '浏览 / 下载', '到期时间'],
    reason: '链接将立即失效，云盘中的文件会保留。',
  },
  users: {
    name: '用户',
    icon: Users,
    columns: ['用户邮箱', '添加时间'],
    reason: '该用户会立即退出，无法再访问云盘。已创建的分享链接仍然有效。',
  },
  agents: {
    name: '密钥',
    icon: KeyRound,
    columns: ['名称', '权限', '到期时间'],
    reason: '使用此密钥的智能体将无法继续调用 API。已创建的链接仍然有效。',
  },
}
const scopeOptions = [
  ['read', '读取', '浏览、预览和下载文件'],
  ['write', '写入', '上传文件、创建文件夹'],
  ['share', '分享', '创建分享页，可设置密码'],
  ['direct', '直链', '生成无需密码的文件网址'],
  ['delete', '删除', '永久删除文件和整个文件夹'],
]
const pageSize = 50
const itemId = (item: Item) => ('email' in item ? item.email : item.id)

function ScopeFields() {
  return (
    <>
      <label className="field">
        密钥名称
        <input required autoFocus name="name" placeholder="例如，资料整理助手" maxLength={60} />
      </label>
      <Expiry initial="1m" />
      <fieldset className="admin-scopes">
        <legend>访问权限</legend>
        {scopeOptions.map(([scope, name, hint]) => (
          <label key={scope} className={scope === 'delete' ? 'danger-text' : undefined}>
            <input
              type="checkbox"
              name="scopes"
              value={scope}
              defaultChecked={scope === 'read' || scope === 'write'}
            />
            <strong>{name}</strong>
            <span>{hint}</span>
          </label>
        ))}
      </fieldset>
      <p className="hint">
        权限适用于整个云盘。即使关闭读取，智能体仍可通过分享或直链获取已知路径的文件。请只勾选必要权限。
      </p>
    </>
  )
}

function Summary({ stats }: { stats: Stats }) {
  return (
    <dl className="admin-summary">
      <div>
        <dt>
          <Link2 />
          链接总数
        </dt>
        <dd>{stats.links.toLocaleString()}</dd>
      </div>
      <div>
        <dt>
          <Eye />
          累计浏览
        </dt>
        <dd>{stats.views.toLocaleString()}</dd>
      </div>
      <div>
        <dt>
          <Download />
          累计下载
        </dt>
        <dd>{stats.downloads.toLocaleString()}</dd>
      </div>
    </dl>
  )
}

function Deadline({ time }: { time: number | null }) {
  const expired = time !== null && time <= Date.now()
  return (
    <td className="admin-date" data-label="到期">
      {expired && <span className="danger-text">已过期 </span>}
      {time === null ? '永久有效' : stamp(time)}
    </td>
  )
}

function Details({ item }: { item: Item }) {
  if ('email' in item)
    return (
      <>
        <th scope="row">
          <div className="admin-item">
            <UserRound />
            <span title={item.email}>{item.email}</span>
          </div>
        </th>
        <td className="admin-date" data-label="添加">
          {stamp(item.created)}
        </td>
      </>
    )
  if ('scopes' in item) {
    const granted = item.scopes.split(',')
    return (
      <>
        <th scope="row">
          <div className="admin-item">
            <KeyRound />
            <span title={item.name}>
              {item.name}
              <small>{item.id}…</small>
            </span>
          </div>
        </th>
        <td className="admin-rights">
          {scopeOptions
            .filter(([key]) => granted.includes(key))
            .map(([, label]) => label)
            .join('、')}
        </td>
        <Deadline time={item.expires} />
      </>
    )
  }
  return (
    <>
      <th scope="row">
        <div className="admin-item">
          <FileIcon name={item.path} />
          <span title={item.path}>
            {item.path.split('/').at(-1)}
            <small>
              {size(item.size)} · {stamp(item.created)}
            </small>
          </span>
        </div>
      </th>
      <td className="admin-kind">
        {item.kind === 'direct' ? (
          '直链'
        ) : item.protected ? (
          <>
            <LockKeyhole />
            密码分享
          </>
        ) : (
          '公开分享'
        )}
      </td>
      <td className="admin-views">
        <span>
          <Eye aria-label="浏览" />
          {item.views.toLocaleString()}
        </span>
        <span>
          <Download aria-label="下载" />
          {item.downloads.toLocaleString()}
        </span>
      </td>
      <Deadline time={item.expires} />
    </>
  )
}

export default function Admin({ section }: { section: Section }) {
  const info = sections[section]
  const path = '/admin/' + section
  const endpoint = location.origin + base
  const create = section === 'users' ? '添加用户' : '创建密钥'
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const [page, setPage] = useState(0)
  const [revision, setRevision] = useState(0)
  const [list, setList] = useState<List>()
  const [stats, setStats] = useState<Stats>()
  const [error, setError] = useState('')
  const refresh = () => setRevision((n) => n + 1)
  const close = () => setDialog(null)

  useEffect(() => {
    let ignore = false
    setList(undefined)
    setError('')
    Promise.all([
      api<List>(path + '?offset=' + page * pageSize),
      section === 'links' ? api<Stats>('/admin/stats') : undefined,
    ])
      .then(([result, summary]) => {
        if (ignore) return
        if (!result.items.length && page > 0) setPage(page - 1)
        else setList(result)
        setStats(summary)
      })
      .catch((e) => {
        if (!ignore) setError(message(e))
      })
    return () => {
      ignore = true
    }
  }, [section, path, page, revision])

  async function submit(data: FormData) {
    if (section === 'users') {
      await api(path, 'POST', { email: data.get('email'), password: data.get('password') })
      close()
    } else {
      const scopes = data.getAll('scopes')
      if (!scopes.length) throw new Error('请至少选择一项访问权限')
      const { key } = await api<{ key: string }>(path, 'POST', {
        name: data.get('name'),
        scopes,
        expiresIn: data.get('expiresIn'),
      })
      setDialog({ type: 'result', key })
    }
    setPage(0)
    refresh()
  }

  async function revoke(item: Item) {
    await api(path + query({ id: itemId(item) }), 'DELETE')
    close()
    if (list?.items.length === 1 && page > 0) setPage(page - 1)
    else refresh()
  }

  return (
    <section className="admin-area">
      <div className="toolbar">
        <h1>{pages[section]}</h1>
        <div className="actions">
          <button className="icon" aria-label="刷新列表" title="刷新列表" onClick={refresh}>
            <RefreshCw />
          </button>
          {section !== 'links' && (
            <button className="primary" onClick={() => setDialog({ type: 'new' })}>
              <Plus />
              {create}
            </button>
          )}
        </div>
      </div>
      {stats && <Summary stats={stats} />}
      {section === 'agents' && (
        <div className="admin-endpoint">
          <span>API 地址</span>
          <code>{endpoint}</code>
          <CopyButton value={endpoint} compact />
          <a href="/openapi.json" target="_blank" rel="noreferrer">
            OpenAPI
          </a>
        </div>
      )}
      {error ? (
        <div className="empty">
          <p className="error" role="alert">
            {error}
          </p>
          <button className="ghost" onClick={refresh}>
            重新加载
          </button>
        </div>
      ) : !list ? (
        <div className="empty" role="status">
          正在加载…
        </div>
      ) : !list.items.length ? (
        <div className="empty admin-empty">
          <info.icon />
          <h2>暂无{info.name}</h2>
          <p>
            {section === 'links'
              ? '在文件列表中创建分享或直链，即可在这里查看访问情况。'
              : section === 'users'
                ? '添加用户，让团队成员通过邮箱和密码登录云盘。'
                : '为智能体创建专用密钥，按需授予文件访问权限。'}
          </p>
        </div>
      ) : (
        <>
          <table aria-label={pages[section]} className={'admin-list admin-' + section}>
            <thead>
              <tr>
                {info.columns.map((label) => (
                  <th key={label} scope="col">
                    {label}
                  </th>
                ))}
                <th scope="col">操作</th>
              </tr>
            </thead>
            <tbody>
              {list.items.map((item) => (
                <tr key={itemId(item)}>
                  <Details item={item} />
                  <td className="admin-buttons">
                    {'path' in item && (
                      <CopyButton
                        compact
                        value={location.origin + (item.kind === 'direct' ? '/d/' : '/s/') + item.id}
                      />
                    )}
                    <button
                      className="ghost danger-text"
                      onClick={() => setDialog({ type: 'revoke', item })}
                    >
                      撤销
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {(page > 0 || list.more) && (
            <nav className="admin-pager" aria-label="列表分页">
              <button
                className="icon"
                aria-label="上一页"
                disabled={!page}
                onClick={() => setPage(page - 1)}
              >
                <ChevronLeft />
              </button>
              第 {page + 1} 页
              <button
                className="icon"
                aria-label="下一页"
                disabled={!list.more}
                onClick={() => setPage(page + 1)}
              >
                <ChevronRight />
              </button>
            </nav>
          )}
        </>
      )}
      {dialog?.type === 'new' && (
        <Modal title={create} close={close}>
          <Form submit={submit} label={create}>
            {section === 'agents' ? (
              <ScopeFields />
            ) : (
              <>
                <label className="field">
                  邮箱
                  <input
                    required
                    autoFocus
                    type="email"
                    name="email"
                    placeholder="name@example.com"
                    maxLength={254}
                    autoComplete="off"
                  />
                </label>
                <Password min={8} fresh placeholder="至少 8 个字符" />
                <p className="hint">
                  授权用户可以浏览、上传、下载、移动、删除和分享全部文件，无法进入管理后台。
                </p>
              </>
            )}
          </Form>
        </Modal>
      )}
      {dialog?.type === 'result' && (
        <Modal title="密钥已创建" close={close}>
          <Result
            value={dialog.key}
            hint="完整密钥仅显示一次。请立即复制并存入密钥管理器，在请求头中使用 Authorization: Bearer <密钥>。"
          />
        </Modal>
      )}
      {dialog?.type === 'revoke' && (
        <Modal title={'撤销' + info.name + '？'} close={close}>
          <Form submit={() => revoke(dialog.item)} label="确认撤销" danger>
            <p className="confirm">
              <strong>
                {'path' in dialog.item
                  ? dialog.item.path
                  : 'name' in dialog.item
                    ? dialog.item.name
                    : dialog.item.email}
              </strong>
            </p>
            {'id' in dialog.item && (
              <p className="admin-reference">
                {'kind' in dialog.item
                  ? (dialog.item.kind === 'direct' ? '/d/' : '/s/') + dialog.item.id
                  : dialog.item.id + '…'}
              </p>
            )}
            <p className="hint">{info.reason}</p>
          </Form>
        </Modal>
      )}
    </section>
  )
}
