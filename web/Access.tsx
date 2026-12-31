import { lazy, Suspense, useEffect, useState, useRef, type FormEvent } from 'react'
import { ArrowRight, Download, Eye, Link2 } from 'lucide-react'
import { Brand, api, base, FileIcon, Form, message, Modal, Password, stamp, size, type User } from './ui'
import { previewFormat } from '../shared/preview'
import { useTransfers } from './transfers'
import { Tasks, pending } from './Queue'

const Preview = lazy(() => import('./Preview'))

export function Login({ enter, problem }: { enter: (u: User) => void; problem: string }) {
  const [admin, set] = useState(true)
  return (
    <div className="access">
      <header>
        <Brand />
      </header>
      <div className="login-box">
        <h1>登录云盘</h1>
        <div className="tabs">
          <button aria-pressed={admin} onClick={() => set(true)}>
            管理员
          </button>
          <button aria-pressed={!admin} onClick={() => set(false)}>
            授权用户
          </button>
        </div>
        {problem && <p className="error">{problem}</p>}
        <Form
          key={String(admin)}
          label={
            <>
              登录 <ArrowRight />
            </>
          }
          submit={async (data) => {
            const user = await api<User>('/login', 'POST', {
              ...Object.fromEntries(data),
              isAdmin: admin,
            })
            enter(user)
          }}
        >
          {!admin && (
            <label className="field">
              邮箱
              <input
                type="email"
                name="email"
                required
                placeholder="请输入邮箱"
                autoComplete="username"
              />
            </label>
          )}
          <Password label={admin ? '管理员密码' : '密码'} />
        </Form>
      </div>
    </div>
  )
}

export function Shared({ id }: { id: string }) {
  const [data, set] = useState<{
    name: string
    size: number
    expires: number | null
    protected: boolean
  }>()
  const [error, fail] = useState('')
  const [preview, setPreview] = useState<{ password?: string }>()
  const [checking, setChecking] = useState(false)
  const [previewError, setPreviewError] = useState('')
  const queue = useTransfers(() => {}, 'share:' + id)
  const form = useRef<HTMLFormElement>(null)
  const endpoint = '/shares/' + id
  const format = data && previewFormat(data.name)
  const downloading = queue.tasks.some(pending)
  useEffect(() => {
    api<NonNullable<typeof data>>(endpoint)
      .then(set)
      .catch((e) => fail(message(e)))
  }, [endpoint])

  function download(password?: string) {
    if (!data || downloading) return
    setPreview(undefined)
    setPreviewError('')
    queue.clear()
    queue.download(base + endpoint + '/download', data.name, data.size, password)
  }

  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!data || checking) return
    const password = data.protected ? String(new FormData(e.currentTarget).get('password')) : undefined
    if ((e.nativeEvent as SubmitEvent).submitter?.getAttribute('value') !== 'preview') {
      download(password)
      return
    }
    setPreviewError('')
    setChecking(true)
    try {
      if (data.protected) await api(endpoint + '/preview', 'POST', { password })
      setPreview({ password })
    } catch (error) {
      setPreviewError(message(error))
    } finally {
      setChecking(false)
    }
  }
  return (
    <div className="access share-access">
      <header>
        <Brand />
      </header>
      <div className="login-box">
        <div className="share-title">
          <Link2 /> 文件分享
        </div>
        {error ? (
          <h2>{error}</h2>
        ) : !data ? (
          <p>正在载入…</p>
        ) : (
          <>
            <div className="share-detail">
              <FileIcon name={data.name} />
              <div>
                <h2>{data.name}</h2>
                <p className="hint">
                  {size(data.size)} · {data.expires ? stamp(data.expires) + ' 到期' : '永久有效'}
                </p>
              </div>
            </div>
            <form ref={form} onSubmit={submit} onInput={() => setPreviewError('')}>
              {data.protected && <Password label="分享密码" placeholder="请输入分享者提供的密码" />}
              {previewError && (
                <p className="error" role="alert">
                  {previewError}
                </p>
              )}
              <div className="share-actions">
                {format && (
                  <button className="secondary" type="submit" value="preview" disabled={checking}>
                    <Eye />
                    {checking ? '验证中…' : '预览'}
                  </button>
                )}
                <button
                  className="primary"
                  type="submit"
                  value="download"
                  disabled={checking || downloading}
                >
                  <Download />
                  {queue.tasks.some((task) => task.status === 'paused') ? '继续下载' : '下载文件'}
                </button>
              </div>
            </form>
            <Tasks queue={queue} panel authorize={() => form.current?.requestSubmit()} />
          </>
        )}
      </div>
      {preview && data && (
        <Modal title={data.name} wide close={() => setPreview(undefined)}>
          <div className="preview">
            <Suspense fallback={<p>正在加载预览…</p>}>
              <Preview name={data.name} size={data.size} url={base + endpoint + '/preview'} />
            </Suspense>
          </div>
          <div className="preview-footer">
            <span className="hint">
              {format?.ext === 'doc' && '仅预览正文 · '}
              {size(data.size)}
            </span>
            <button
              className="primary"
              disabled={downloading}
              onClick={() => download(preview.password)}
            >
              <Download />
              下载文件
            </button>
          </div>
        </Modal>
      )}
    </div>
  )
}
