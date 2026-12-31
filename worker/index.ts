import { checkPath, database, HttpError, json, readJson, type Env } from './common'
import { validSettings } from '../shared/transfers'
import { files, serveFile } from './files'
import { identify, login, logout } from './auth'
import { admin } from './admin'
import { createLink, publicLink } from './links'
export { Drive } from './drive'

// Adding a new storage route never grants existing API keys access automatically.
const permissions: Record<string, string[]> = {
  'GET /files': ['read'],
  'PUT /files': ['write'],
  'DELETE /files': ['delete'],
  'PATCH /files': ['read', 'write', 'delete'],
  'POST /folders': ['write'],
  'POST /uploads': ['write'],
  'PUT /uploads': ['write'],
  'DELETE /uploads': ['write'],
  'POST /uploads/complete': ['write'],
  'GET /download': ['read'],
  'HEAD /download': ['read'],
  'GET /preview': ['read'],
  'HEAD /preview': ['read'],
  'POST /shares': ['share'],
  'POST /direct': ['direct'],
}

async function route(request: Request, env: Env, ctx: ExecutionContext) {
  if (!env.ADMIN_PASSWORD || env.ADMIN_PASSWORD === 'replace-with-a-unique-long-password')
    throw new HttpError(503, '请先在 Worker 中设置 ADMIN_PASSWORD')
  const url = new URL(request.url)
  const { pathname } = url
  const method = request.method
  const origin = request.headers.get('Origin')
  if (!['GET', 'HEAD'].includes(method) && origin && origin !== url.origin)
    throw new HttpError(403, '不允许跨站写入')
  const share = /^\/api\/v1\/shares\/([A-Za-z0-9_-]{8,64})(?:\/(download|preview))?$/.exec(pathname)
  const direct = /^\/d\/([A-Za-z0-9_-]{8,64})$/.exec(pathname)
  if (share) {
    const action = share[2] === 'download' || share[2] === 'preview' ? share[2] : 'info'
    return publicLink(request, env, share[1], action, ctx)
  }
  if (direct) return publicLink(request, env, direct[1], 'direct', ctx)
  if (pathname === '/api/v1/transfer-settings' && method === 'GET')
    return json(await database(env).transferSettings())
  if (pathname === '/api/v1/login' && method === 'POST') {
    const db = database(env)
    for (let page = 0; !(await db.hydrate()); page++) {
      if (page >= 19) throw new HttpError(503, '正在导入旧版数据，进度已保存，请稍后重试')
    }
    return login(request, env)
  }
  const user = await identify(request, env)
  if (pathname === '/api/v1/session' && method === 'GET')
    return json({ role: user?.role ?? null, email: user?.email, uid: user?.uid, scopes: user?.scopes })
  if (pathname === '/api/v1/logout' && method === 'POST') return logout(request, env, user?.sid)
  if (!user) throw new HttpError(401, '请先登录或提供 API 密钥')
  if (pathname.startsWith('/api/v1/admin/')) {
    if (user.role !== 'admin') throw new HttpError(403, '需要管理员权限')
    if (pathname === '/api/v1/admin/transfer-settings' && method === 'PUT') {
      const value = await readJson(request)
      if (!validSettings(value)) throw new HttpError(400, '并发数只支持 auto、1、4 或 8')
      return json(
        await database(env).transferSettings({ upload: value.upload, download: value.download }),
      )
    }
    return admin(request, env, url)
  }
  const path = pathname.slice('/api/v1'.length)
  const required = permissions[method + ' ' + path]
  if (!pathname.startsWith('/api/v1/') || !required) throw new HttpError(404, '接口不存在')
  if (!required.every((s) => user.scopes.includes(s)))
    throw new HttpError(403, '此密钥缺少权限 · ' + required.join(', '))
  if (path === '/shares' || path === '/direct') return createLink(request, env, path === '/direct')
  if (path === '/download' || path === '/preview')
    return serveFile(request, env, checkPath(url.searchParams.get('path')), path === '/preview')
  return files(request, env, pathname)
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    try {
      return await route(request, env, ctx)
    } catch (error) {
      if (error instanceof HttpError) return json({ error: error.message }, error.status)
      console.error(
        error instanceof Error
          ? error.name + ' ' + error.stack?.split('\n').slice(1).join('\n')
          : 'Worker error',
      )
      return json({ error: '服务暂时不可用，请稍后重试' }, 500)
    }
  },
} satisfies ExportedHandler<Env>
