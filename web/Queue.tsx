import {
  ArrowDownToLine,
  ArrowUpFromLine,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FileInput,
  Pause,
  Play,
  RotateCw,
  X,
} from 'lucide-react'
import { size } from './ui'
import { type Transfer, type useTransfers } from './transfers'

export type Queue = ReturnType<typeof useTransfers>
export const pending = (t: Transfer) => t.status === 'running' || t.status === 'queued'

function describe(t: Transfer, pct: number) {
  if (t.error) return t.error
  if (t.browserManaged) return '已交由浏览器下载'
  if (t.status === 'cancelled') return '已取消'
  if (t.status === 'done') return '已完成'
  if (t.status === 'queued') return '等待中'
  if (t.status === 'paused') {
    if (t.offline) return '等待联网'
    if (t.needsFile) return '请选择原文件'
    return '已暂停 · ' + pct + '%'
  }
  if (t.checking) return '正在校验原文件…'
  if (pct === 100) return t.direction === 'upload' ? '正在确认…' : '正在保存…'
  return pct + '%'
}
function remaining(seconds: number) {
  if (seconds < 60) return Math.max(1, Math.ceil(seconds)) + ' 秒'
  if (seconds < 3600) return Math.ceil(seconds / 60) + ' 分钟'
  return Math.floor(seconds / 3600) + ' 小时 ' + Math.floor((seconds / 60) % 60) + ' 分钟'
}

function chooseFile(queue: Queue, t: Transfer) {
  const input = document.createElement('input')
  input.type = 'file'
  input.onchange = () => {
    const file = input.files?.[0]
    if (file) queue.resume(t.id, file)
  }
  input.click()
}

export function Tasks({
  queue,
  panel = false,
  authorize,
}: {
  queue: Queue
  panel?: boolean
  authorize?: () => void
}) {
  return (
    <div className="task-list" aria-live="polite">
      {[...queue.tasks].reverse().map((t) => {
        const active = pending(t)
        const resumable = t.status === 'paused' || t.status === 'error'
        const pct = t.total ? Math.floor((t.loaded / t.total) * 100) : 0
        const label = describe(t, pct)
        return (
          <div className={'job ' + t.status} key={t.id}>
            <span className="file-icon blue">
              {t.direction === 'download' ? <ArrowDownToLine /> : <ArrowUpFromLine />}
            </span>
            <div className="job-data">
              <strong title={t.name}>{t.name}</strong>
              <div className="job-label">
                <span>
                  {t.direction === 'download' ? '下载' : '上传'} ·{' '}
                  {active || resumable ? size(t.loaded) + ' / ' : ''}
                  {size(t.total)}
                </span>
                <span>{label}</span>
              </div>
              {!t.browserManaged && (
                <progress value={t.status === 'done' ? 100 : pct} max={100} aria-label={t.name} />
              )}
              {t.status === 'running' && !t.checking && t.loaded < t.total && (
                <div className="job-speed">
                  {t.lanes > 0 && <span>{t.lanes} 路</span>}
                  {t.speed > 0 ? (
                    <>
                      <span>{size(t.speed)}/s</span>
                      <span>剩余约 {remaining((t.total - t.loaded) / t.speed)}</span>
                    </>
                  ) : (
                    <span>{t.lanes ? '测速中…' : '正在准备…'}</span>
                  )}
                </div>
              )}
              {t.localOnly && (active || resumable) && (
                <span className="hint">无法保存进度，请保持页面打开</span>
              )}
              {t.limited && (active || resumable) && (
                <span className="hint">浏览器存储受限，暂停后未缓存的部分需重传</span>
              )}
            </div>
            {active || resumable ? (
              <div className="job-buttons">
                {active ? (
                  <button
                    className="icon"
                    aria-label="暂停"
                    title="暂停"
                    onClick={() => queue.pause(t.id)}
                  >
                    <Pause />
                  </button>
                ) : t.needsFile ? (
                  <button
                    className="icon"
                    aria-label="选择原文件"
                    title="选择原文件继续上传"
                    onClick={() => chooseFile(queue, t)}
                  >
                    <FileInput />
                  </button>
                ) : (
                  <button
                    className="icon"
                    aria-label={t.status === 'error' ? '重试' : '继续'}
                    title={t.status === 'error' ? '重试' : '继续'}
                    onClick={authorize ?? (() => queue.resume(t.id))}
                  >
                    {t.status === 'error' ? <RotateCw /> : <Play />}
                  </button>
                )}
                <button
                  className="icon"
                  aria-label="取消"
                  title="取消并清除进度"
                  onClick={() => queue.cancel(t.id)}
                >
                  <X />
                </button>
              </div>
            ) : t.status === 'done' ? (
              <CheckCircle2 className="ok" />
            ) : null}
          </div>
        )
      })}
      {!panel && !queue.tasks.length && (
        <div className="empty">
          <img src="/folder.svg" alt="" />
          <h2>暂无传输记录</h2>
          <p>上传、下载和本机未完成的任务会显示在这里。</p>
        </div>
      )}
    </div>
  )
}
export function TransferPanel({
  queue,
  collapsed,
  set,
}: {
  queue: Queue
  collapsed: boolean
  set: (v: boolean) => void
}) {
  const running = queue.tasks.filter(pending).length
  return (
    <aside className="transfer-panel">
      <button className="panel-title" onClick={() => set(!collapsed)} aria-expanded={!collapsed}>
        {running ? '正在传输 ' + running + ' 项' : '传输记录 · ' + queue.tasks.length}
        {collapsed ? <ChevronUp /> : <ChevronDown />}
      </button>
      {!collapsed && (
        <>
          <Tasks queue={queue} panel />
          <button className="ghost clear" disabled={!queue.canClear} onClick={queue.clear}>
            清除已结束记录
          </button>
        </>
      )}
    </aside>
  )
}
