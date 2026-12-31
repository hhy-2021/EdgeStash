import { database, HttpError, json, readJson, type Env } from './common'
import { digest, scopes, secret } from './auth'
import { expiry } from './links'

export async function admin(request: Request, env: Env, url: URL) {
  const db = database(env)
  if (url.pathname === '/api/v1/admin/stats' && request.method === 'GET') return json(await db.stats())
  const entity = url.pathname.slice('/api/v1/admin/'.length)
  if (entity !== 'users' && entity !== 'agents' && entity !== 'links')
    throw new HttpError(404, '接口不存在')
  if (request.method === 'GET') {
    const offset = Number(url.searchParams.get('offset') || 0)
    if (!Number.isSafeInteger(offset) || offset < 0) throw new HttpError(400, '分页参数无效')
    return json(await db.list(entity, offset))
  }
  if (request.method === 'DELETE') {
    const id = url.searchParams.get('id')
    if (!id || !(await db.revoke(entity, id))) throw new HttpError(404, '记录不存在')
    return json({ ok: true })
  }
  if (request.method === 'POST' && entity === 'users') {
    const { email, password } = await readJson(request)
    if (typeof email !== 'string' || email.length > 254 || !/^\S+@[^\s@]+\.[^\s@]+$/.test(email.trim()))
      throw new HttpError(400, '请填写有效的邮箱')
    if (typeof password !== 'string' || password.length < 8 || password.length > 256)
      throw new HttpError(400, '密码长度应为 8 到 256 个字符')
    if (!(await db.register(email.trim(), password))) throw new HttpError(409, '该邮箱已经添加')
    return json({ email: email.trim() }, 201)
  }
  if (request.method === 'POST' && entity === 'agents') {
    const { name, scopes: allowed, expiresIn } = await readJson(request)
    if (typeof name !== 'string' || !name.trim() || name.length > 60)
      throw new HttpError(400, '请为密钥填写名称，最多 60 个字符')
    if (!Array.isArray(allowed) || !allowed.length || !allowed.every((s) => scopes.includes(s)))
      throw new HttpError(400, '请选择有效权限')
    const key = 'es_' + secret()
    const id = key.slice(0, 15)
    const expires = expiry(expiresIn ?? '1m')
    await db.createKey({
      id,
      name: name.trim(),
      hash: await digest(key),
      scopes: [...new Set(allowed)].join(','),
      created: Date.now(),
      expires,
    })
    return json({ id, key, expires }, 201)
  }
  throw new HttpError(405, '不支持此操作')
}
