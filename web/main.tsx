import { useEffect, useState, useRef, useMemo } from 'react'
import { createRoot } from 'react-dom/client'
import {
  Folder,
  ArrowDownUp,
  Link2,
  Users,
  KeyRound,
  LogOut,
  Menu,
  X,
  SlidersHorizontal,
} from 'lucide-react'
import './style.css'
import { api, base, Brand, message, query, type User, type Entry } from './ui'
import { Login, Shared } from './Access'
import Files from './Files'
import Admin, { pages, type Section } from './Admin'
import { useTransfers } from './transfers'
import { Tasks, pending, TransferPanel } from './Queue'
import TransferSettings from './TransferSettings'

type Tab = 'files' | 'queue' | 'settings' | Section
const tabs = { files: '全部文件', queue: '传输列表', ...pages, settings: '传输设置' }
const icons = {
  files: Folder,
  queue: ArrowDownUp,
  links: Link2,
  agents: KeyRound,
  users: Users,
  settings: SlidersHorizontal,
}
function Workspace({ user, exit }: { user: User; exit: () => void }) {
  const admin = user.role === 'admin'
  function locationState() {
    let tab = new URLSearchParams(location.search).get('tab') as Tab
    if (!Object.hasOwn(tabs, tab) || (!admin && tab !== 'queue')) tab = 'files'
    return { tab, folder: new URLSearchParams(location.search).get('folder') || '' }
  }
  const [{ tab, folder }, setState] = useState(locationState)
  const [version, update] = useState(0)
  const [drawer, setDrawer] = useState(false)
  const [collapsed, collapse] = useState(false)
  const refresh = () => update((n) => n + 1)
  const refreshTimer = useRef<number>(0)
  const queue = useTransfers(
    () => {
      if (!refreshTimer.current)
        refreshTimer.current = window.setTimeout(() => {
          refreshTimer.current = 0
          refresh()
        }, 250)
    },
    admin ? 'admin' : 'user:' + (user.uid ?? user.email),
  )
  useEffect(() => () => clearTimeout(refreshTimer.current), [])
  const active = queue.tasks.filter(pending).length
  useEffect(() => {
    const back = () => setState(locationState())
    const escape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDrawer(false)
    }
    window.addEventListener('popstate', back)
    window.addEventListener('keydown', escape)
    return () => {
      window.removeEventListener('popstate', back)
      window.removeEventListener('keydown', escape)
    }
  }, [])
  useEffect(() => {
    if (!active) return
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault()
      e.returnValue = true
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [active])
  function go(tab: Tab, folder = '') {
    history.pushState(
      null,
      '',
      '/' + (tab !== 'files' ? query({ tab }) : folder ? query({ folder }) : ''),
    )
    setState({ tab, folder })
    setDrawer(false)
    window.scrollTo(0, 0)
  }
  function download(entry: Entry) {
    collapse(false)
    queue.download(base + '/download' + query({ path: entry.path }), entry.name, entry.size)
  }
  function nav(key: Tab) {
    const Icon = icons[key]
    return (
      <button key={key} onClick={() => go(key)} aria-current={key === tab ? 'page' : undefined}>
        <Icon />
        {tabs[key]}
        {key === 'queue' && active > 0 && <b>{active}</b>}
      </button>
    )
  }
  async function logout() {
    if (active && !window.confirm('退出会中断正在传输的文件，确认退出？')) return
    try {
      await api('/logout', 'POST')
      exit()
    } catch (e) {
      window.alert(message(e))
    }
  }
  // Transfer commands use the queue's persistent job map. Rendering progress
  // should never sort or render the whole file list again.
  const browser = useMemo(
    () => (
      <Files
        key={folder}
        {...{ folder, refresh, version, download }}
        navigate={(path) => go('files', path)}
        upload={(files) => {
          collapse(false)
          queue.upload(files, folder)
        }}
      />
    ),
    [folder, version],
  )
  return (
    <div className="workspace">
      <header className="mobile-head">
        <button className="icon" onClick={() => setDrawer(true)} aria-label="打开导航">
          <Menu />
        </button>
        <Brand />
      </header>
      {drawer && <button className="scrim" onClick={() => setDrawer(false)} aria-label="收起导航" />}
      <aside className={'rail' + (drawer ? ' shown' : '')}>
        <div className="brand-row">
          <Brand />
          <button className="icon" aria-label="关闭导航" onClick={() => setDrawer(false)}>
            <X />
          </button>
        </div>
        <nav>
          {nav('files')}
          {nav('queue')}
          {admin && (
            <>
              <h3>管理后台</h3>
              {nav('links')}
              {nav('users')}
              {nav('agents')}
              {nav('settings')}
            </>
          )}
        </nav>
        <div className="profile">
          <span>{admin ? '管' : user.email?.at(0)?.toUpperCase()}</span>
          <strong title={user.email}>{admin ? '管理员' : user.email}</strong>
          <button className="icon" title="退出登录" aria-label="退出登录" onClick={logout}>
            <LogOut />
          </button>
        </div>
      </aside>
      <main>
        {tab === 'files' ? (
          browser
        ) : tab === 'queue' ? (
          <>
            <div className="toolbar">
              <h1>传输列表</h1>
              <button className="secondary" onClick={queue.clear} disabled={!queue.canClear}>
                清除已结束记录
              </button>
            </div>
            <Tasks queue={queue} />
          </>
        ) : tab === 'settings' ? (
          <TransferSettings queue={queue} />
        ) : (
          <Admin key={tab} section={tab} />
        )}
      </main>
      {tab !== 'queue' && queue.tasks.length > 0 && (
        <TransferPanel queue={queue} collapsed={collapsed} set={collapse} />
      )}
    </div>
  )
}

function App() {
  const [user, set] = useState<User | null>()
  const [error, fail] = useState('')
  function exit() {
    set(null)
    history.replaceState(null, '', '/')
  }
  useEffect(() => {
    api<User>('/session')
      .then((u) => set(u.role ? u : null))
      .catch((e) => {
        fail(message(e))
        set(null)
      })
    window.addEventListener('signed-out', exit)
    return () => window.removeEventListener('signed-out', exit)
  }, [])
  if (user === undefined)
    return (
      <div className="boot">
        <Brand />
      </div>
    )
  return user ? <Workspace user={user} exit={exit} /> : <Login enter={set} problem={error} />
}

const shared = location.pathname.match(/^\/s\/([\w-]+)\/?$/)
createRoot(document.getElementById('root')!).render(shared ? <Shared id={shared[1]} /> : <App />)
