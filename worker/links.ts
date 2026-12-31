import { checkPath, database, HttpError, json, readJson, type Env } from './common'
import { grantShare, hasShareGrant, throttle } from './auth'
import { serveFile } from './files'
import { previewFormat } from '../shared/preview'

export function expiry(value: unknown) {
  if (value === 'permanent') return null
  const ms = new Map<unknown, number>([
    ['1h', 3600000],
    ['1d', 86400000],
    ['1m', 2592000000],
  ]).get(value)
  if (!ms) throw new HttpError(400, '无效的有效期')
  return Date.now() + ms
}

export async function createLink(request: Request, env: Env, direct: boolean) {
  const body = await readJson(request)
  const path = checkPath(body.path)
  const expires = expiry(body.expiresIn ?? '1d')
  const password = body.password ?? ''
  if (typeof password !== 'string' || password.length > 256)
    throw new HttpError(400, '密码最长 256 个字符')
  if (password && direct) throw new HttpError(400, '直链不支持密码，请改用分享链接')
  const object = await env.R2_BUCKET.head(path)
  if (!object) throw new HttpError(404, '文件不存在')
  const id = crypto.randomUUID().replaceAll('-', '')
  const kind = direct ? 'direct' : 'share'
  await database(env).addLink(
    {
      id,
      kind,
      path,
      version: object.version,
      size: object.size,
      expires,
      created: Date.now(),
      views: 0,
      downloads: 0,
    },
    password,
  )
  return json(
    {
      id,
      kind,
      url: new URL(request.url).origin + (direct ? '/d/' : '/s/') + id,
      expires,
      protected: !!password,
    },
    201,
  )
}

export async function publicLink(
  request: Request,
  env: Env,
  id: string,
  action: 'direct' | 'info' | 'preview' | 'download',
  ctx: ExecutionContext,
) {
  const direct = action === 'direct'
  const info = action === 'info'
  const preview = action === 'preview'
  const db = database(env)
  if (info && request.method !== 'GET') throw new HttpError(405, '请使用 GET')
  let link = await db.link(id, info)
  for (let page = 1; link === 'importing'; page++) {
    if (page >= 20) throw new HttpError(503, '正在导入旧版数据，进度已保存，请稍后重试')
    link = await db.link(id, info)
  }
  if (!link || link.kind !== (direct ? 'direct' : 'share'))
    throw new HttpError(404, '链接不存在或已被撤销')
  if (link.expires !== null && link.expires <= Date.now()) throw new HttpError(410, '链接已过期')
  const path = checkPath(link.path)
  if (info) {
    return json({
      name: path.split('/').at(-1),
      size: link.size,
      expires: link.expires,
      protected: link.protected,
    })
  }
  if (!['GET', 'HEAD'].includes(request.method) && !(request.method === 'POST' && !direct))
    throw new HttpError(405, '请求方法无效')
  if (preview && !previewFormat(path)) throw new HttpError(415, '暂不支持预览该文件')
  if (link.protected && request.method !== 'POST') {
    if (direct || !(await hasShareGrant(request, env, id, action)))
      throw new HttpError(403, '请重新输入分享密码')
  } else if (link.protected) {
    await throttle(request, env, 'share')
    const { password } = await readJson(request)
    if (typeof password !== 'string' || !(await db.checkLinkPassword(id, password)))
      throw new HttpError(403, '分享密码错误')
  }
  if (
    !direct &&
    request.method === 'POST' &&
    (preview || request.headers.get('X-Edge-Authorize') === '1')
  ) {
    return link.protected ? grantShare(request, env, id, action, link.expires) : json({ ok: true })
  }
  let version = link.version
  if (!version) {
    const current = await env.R2_BUCKET.head(path)
    if (!current || current.size !== link.size || current.uploaded.getTime() > link.created)
      throw new HttpError(410, '原文件已变更，请联系分享者')
    version = current.version
  }
  // The link and its permissions are always checked before accessing cached bytes.
  const hot =
    !preview && !link.protected && request.method === 'GET' && link.downloads >= 2
      ? { ctx, id, size: link.size, expires: link.expires }
      : undefined
  const response = await serveFile(request, env, path, direct || preview, version, hot)
  if (
    !preview &&
    request.method !== 'HEAD' &&
    (response.status === 200 || response.headers.get('Content-Range')?.startsWith('bytes 0-'))
  ) {
    ctx.waitUntil(db.count(id, 'downloads').catch(() => console.warn('下载计数更新失败')))
  }
  return response
}
