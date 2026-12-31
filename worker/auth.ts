import { jwtVerify, SignJWT } from 'jose'
import { database, HttpError, json, readJson, type Env } from './common'

export const scopes = ['read', 'write', 'delete', 'share', 'direct']

type Identity = {
  role: 'admin' | 'user' | 'agent'
  email?: string
  uid?: string
  scopes: string[]
  sid?: string
}

const issuer = 'edgestash-v2'
const sessionSeconds = 86_400
const iterations = 100_000
const encoder = new TextEncoder()
const legacyHash = /^[0-9a-f]{64}$/

function hex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

export function secret() {
  return hex(crypto.getRandomValues(new Uint8Array(32)))
}

export async function digest(input: string) {
  return hex(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(input))))
}

function equal(a: string, b: string) {
  return crypto.subtle.timingSafeEqual(encoder.encode(a), encoder.encode(b))
}

async function derive(password: string, salt: string) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, [
    'deriveBits',
  ])
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode(salt), iterations },
    key,
    256,
  )
  return hex(new Uint8Array(bits))
}

export async function hashPassword(password: string) {
  const salt = secret().slice(0, 32)
  return ['pbkdf2', iterations, salt, await derive(password, salt)].join('$')
}

export async function matches(password: unknown, hash: string) {
  if (typeof password !== 'string' || !password) return false
  if (legacyHash.test(hash)) return equal(await digest(password), hash)
  const [scheme, rounds, salt, key, extra] = hash.split('$')
  if (
    scheme !== 'pbkdf2' ||
    rounds !== String(iterations) ||
    extra !== undefined ||
    !/^[0-9a-f]{32}$/.test(salt) ||
    !legacyHash.test(key)
  )
    return false
  return equal(await derive(password, salt), key)
}

export async function throttle(request: Request, env: Env, kind: string) {
  const ip = request.headers.get('CF-Connecting-IP') || 'local'
  if (!(await database(env).attempt(kind + ':' + ip))) {
    throw new HttpError(429, '尝试次数过多，请稍候再试')
  }
}

function sessionCookie(request: Request, token: string) {
  const secure = new URL(request.url).protocol === 'https:' ? '; Secure' : ''
  return `edge_session=${token}; Path=/; Max-Age=${token ? sessionSeconds : 0}; HttpOnly; SameSite=Lax${secure}`
}

async function signingKey(env: Env, purpose = 'session') {
  // Separate this signing key from legacy tokens and stored password hashes.
  return new Uint8Array(
    await crypto.subtle.digest(
      'SHA-256',
      encoder.encode(issuer + ':' + purpose + ':' + env.ADMIN_PASSWORD),
    ),
  )
}

type Grant = 'preview' | 'download'

// Native viewers and parallel downloads issue their own GET and Range requests.
// Keep credentials out of URLs and isolate the two grants even for the same link.
export async function grantShare(
  request: Request,
  env: Env,
  id: string,
  action: Grant,
  expires: number | null,
) {
  const lifetime = action === 'preview' ? 15 : 60
  const until = Math.min(expires ?? Infinity, Date.now() + lifetime * 60_000)
  const token = await new SignJWT({})
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(issuer)
    .setAudience(action)
    .setSubject(id)
    .setExpirationTime(Math.floor(until / 1000))
    .sign(await signingKey(env, action))
  const response = json({ ok: true })
  const secure = request.url.startsWith('https:') ? '; Secure' : ''
  const age = Math.max(0, Math.ceil((until - Date.now()) / 1000))
  response.headers.set(
    'Set-Cookie',
    `edge_${action}=${token}; Path=/api/v1/shares/${id}/${action}; Max-Age=${age}; HttpOnly; SameSite=Strict${secure}`,
  )
  return response
}

export async function hasShareGrant(request: Request, env: Env, id: string, action: Grant) {
  const cookie = new RegExp(`(?:^|;\\s*)edge_${action}=([^;]+)`)
  const token = cookie.exec(request.headers.get('Cookie') || '')?.[1]
  if (!token) return false
  const verified = await jwtVerify(token, await signingKey(env, action), {
    issuer,
    audience: action,
    subject: id,
    algorithms: ['HS256'],
    requiredClaims: ['exp'],
  }).catch(() => null)
  return !!verified
}

export async function login(request: Request, env: Env) {
  await throttle(request, env, 'login')
  const { email, password, isAdmin } = await readJson(request)
  if (typeof password !== 'string' || !password) throw new HttpError(400, '请输入密码')
  const db = database(env)
  const invalid = new HttpError(401, '账号或密码错误')
  let uid: string
  let profile: { role: 'admin' | 'user'; email?: string; uid?: string }
  if (isAdmin === true) {
    if (!env.ADMIN_PASSWORD || !equal(await digest(password), await digest(env.ADMIN_PASSWORD)))
      throw invalid
    uid = 'admin'
    profile = { role: 'admin' }
  } else {
    if (typeof email !== 'string' || !email.trim()) throw new HttpError(400, '请输入邮箱')
    const address = email.trim()
    const account = await db.authenticate(address, password)
    if (!account) throw invalid
    uid = account.uid
    profile = { role: 'user', email: account.email, uid }
  }
  const sid = crypto.randomUUID()
  const token = await new SignJWT(profile)
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuer(issuer)
    .setJti(sid)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + sessionSeconds)
    .sign(await signingKey(env))
  await db.login(sid, uid)
  const response = json(profile)
  response.headers.set('Set-Cookie', sessionCookie(request, token))
  return response
}

export async function identify(request: Request, env: Env): Promise<Identity | null> {
  const authorization = request.headers.get('Authorization')
  if (authorization !== null) {
    // An explicit agent request must never inherit a simultaneous browser session.
    const key = /^Bearer +(es_[a-f0-9]{64})$/i.exec(authorization)?.[1]
    if (!key) return null
    const granted = await database(env).scopes(await digest(key))
    const allowed = scopes.filter((scope) => granted.includes(scope))
    return allowed.length ? { role: 'agent', scopes: allowed } : null
  }

  const token = /(?:^|;\s*)edge_session=([^;]+)/.exec(request.headers.get('Cookie') || '')?.[1]
  if (!token || !env.ADMIN_PASSWORD) return null
  const verified = await jwtVerify(token, await signingKey(env), {
    issuer,
    algorithms: ['HS256'],
    requiredClaims: ['jti', 'iat', 'exp'],
  }).catch(() => null)
  if (!verified) return null
  const { role, email, uid, jti } = verified.payload
  if (typeof jti !== 'string' || !(await database(env).valid(jti))) return null
  if (role === 'admin') return { role, sid: jti, scopes }
  if (role === 'user' && typeof email === 'string')
    return { role, email, uid: typeof uid === 'string' ? uid : undefined, sid: jti, scopes }
  return null
}

export async function logout(request: Request, env: Env, sid?: string) {
  if (sid) await database(env).logout(sid)
  const response = json({ success: true })
  response.headers.set('Set-Cookie', sessionCookie(request, ''))
  return response
}
