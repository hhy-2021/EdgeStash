import { useState } from 'react'
import { ArrowDownToLine, ArrowUpFromLine, Check } from 'lucide-react'
import { laneModes, type Settings } from '../shared/transfers'
import type { Queue } from './Queue'
import { message } from './ui'

export default function TransferSettings({ queue }: { queue: Queue }) {
  const [draft, edit] = useState<Settings>()
  const value = draft ?? queue.settings
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState(false)
  const [error, fail] = useState('')
  const changed = value.upload !== queue.settings.upload || value.download !== queue.settings.download
  async function save() {
    setBusy(true)
    fail('')
    try {
      await queue.configure(value)
      edit(undefined)
      setSaved(true)
    } catch (error) {
      fail(message(error))
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="transfer-settings">
      <div className="toolbar">
        <h1>传输设置</h1>
      </div>
      <h2>并发连接数</h2>
      <p className="hint">
        同一页面的多个文件共用连接。设置适用于云盘和分享页，其他用户刷新页面后生效。
      </p>
      {(['upload', 'download'] as const).map((direction) => {
        const label = direction === 'upload' ? '上传' : '下载'
        return (
          <div className="setting-row" key={direction}>
            <strong>
              {direction === 'upload' ? <ArrowUpFromLine /> : <ArrowDownToLine />}
              {label}
            </strong>
            <div className="tabs" role="group" aria-label={label + '并发数'}>
              {laneModes.map((mode) => (
                <button
                  key={mode}
                  disabled={busy}
                  aria-pressed={value[direction] === mode}
                  onClick={() => {
                    edit({ ...value, [direction]: mode })
                    setSaved(false)
                    fail('')
                  }}
                >
                  {mode === 'auto' ? '自动' : mode + ' 路'}
                </button>
              ))}
            </div>
          </div>
        )
      })}
      <p className="hint">
        建议先用自动模式，遇到网络波动会降低并发。多路分片会增加请求数，网速提升取决于线路和设备。
      </p>
      <div className="actions">
        <button className="primary" onClick={save} disabled={!changed || busy}>
          {busy ? '保存中…' : '保存设置'}
        </button>
        {saved && (
          <span role="status">
            <Check />
            已保存
          </span>
        )}
        {error && (
          <span role="alert" className="error">
            {error}
          </span>
        )}
      </div>
    </section>
  )
}
