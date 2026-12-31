import { DurableObject } from 'cloudflare:workers'
import type { Env } from './common'
import { hashPassword, matches } from './auth'
import { defaults, validSettings, type Settings } from '../shared/transfers'

export type Link = {
  id: string
  path: string
  version: string | null
  size: number
  kind: 'share' | 'direct'
  hash: string | null
  created: number
  expires: number | null
  views: number
  downloads: number
}
export type Account = { email: string; hash: string; created: number; uid: string }
export type AgentKey = {
  id: string
  name: string
  hash: string
  scopes: string
  created: number
  expires: number | null
}

type Legacy = {
  email: string
  passwordHash: string
  createdAt: number
  filePath: string
  fileSize: number
  expiresAt: number | null
  viewCount: number
  downloadCount: number
}

// One small, transactional metadata store per deployment. File bytes never pass through it.
export class Drive extends DurableObject<Env> {
  private sql: SqlStorage
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env)
    this.sql = ctx.storage.sql
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS users (email TEXT PRIMARY KEY, hash TEXT NOT NULL, created INTEGER, uid TEXT);
      CREATE TABLE IF NOT EXISTS links (id TEXT PRIMARY KEY, path TEXT, version TEXT, size INTEGER,
        kind TEXT, hash TEXT, created INTEGER, expires INTEGER, views INTEGER, downloads INTEGER);
      CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, name TEXT, hash TEXT UNIQUE, scopes TEXT, created INTEGER, expires INTEGER);
      CREATE TABLE IF NOT EXISTS totals (id INTEGER PRIMARY KEY, views INTEGER, downloads INTEGER);
      CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, path TEXT, until INTEGER);
      CREATE TABLE IF NOT EXISTS attempts (ip TEXT PRIMARY KEY, n INTEGER, until INTEGER);
      CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, uid TEXT, until INTEGER);
      CREATE TABLE IF NOT EXISTS migration (id INTEGER PRIMARY KEY, prefix TEXT, cursor TEXT);
      CREATE TABLE IF NOT EXISTS transfers (id INTEGER PRIMARY KEY, settings TEXT);
      CREATE INDEX IF NOT EXISTS sessions_until ON sessions(until);
      CREATE INDEX IF NOT EXISTS attempts_until ON attempts(until);
      CREATE INDEX IF NOT EXISTS links_time ON links(created DESC,id);
      CREATE INDEX IF NOT EXISTS users_time ON users(created DESC,email);
      CREATE INDEX IF NOT EXISTS users_uid ON users(uid);
      CREATE INDEX IF NOT EXISTS agents_time ON agents(created DESC,id);
    `)
  }

  // Import legacy KV once. Commit each page with its cursor, so a retry can never
  // double-count visits or reintroduce revoked users after a deployment.
  private importing?: Promise<boolean>
  async hydrate() {
    if (this.sql.exec("SELECT 1 FROM migration WHERE prefix='done'").toArray().length) return true
    this.importing ??= this.importPage().finally(() => {
      this.importing = undefined
    })
    return this.importing
  }

  private async importPage() {
    const kv = this.env.KV_STORE
    const state = this.sql
      .exec<{ prefix: string; cursor: string }>('SELECT * FROM migration')
      .toArray()[0]
    const prefix = state?.prefix || 'user:'
    if (!state) {
      const old = await kv.get(['stats:totalViews', 'stats:totalDownloads'])
      this.sql.exec(
        'INSERT OR IGNORE INTO totals VALUES (1,?,?)',
        Number(old.get('stats:totalViews')) || 0,
        Number(old.get('stats:totalDownloads')) || 0,
      )
    }
    const page = await kv.list({ prefix, limit: 100, cursor: state?.cursor || undefined })
    const keys = page.keys.map((k) => k.name)
    const records = keys.length ? await kv.get<Legacy>(keys, 'json') : new Map<string, Legacy>()
    const next = !page.list_complete ? prefix : prefix === 'user:' ? 'share:' : 'done'
    this.ctx.storage.transactionSync(() => {
      for (const [key, data] of records) {
        if (!data) continue
        if (prefix === 'user:' && data.email && data.passwordHash)
          this.createUser({
            email: data.email,
            hash: data.passwordHash,
            created: data.createdAt || 0,
            uid: crypto.randomUUID(),
          })
        if (prefix === 'share:' && data.filePath)
          this.createLink({
            id: key.slice(6),
            kind: 'share',
            path: data.filePath,
            version: null,
            size: data.fileSize || 0,
            hash: data.passwordHash || null,
            created: data.createdAt || 0,
            expires: data.expiresAt ?? null,
            views: data.viewCount || 0,
            downloads: data.downloadCount || 0,
          })
      }
      this.sql.exec(
        'INSERT OR REPLACE INTO migration VALUES (1,?,?)',
        next,
        page.list_complete ? '' : page.cursor,
      )
    })
    return next === 'done'
  }

  transferSettings(value?: Settings) {
    if (value && validSettings(value)) {
      this.sql.exec('INSERT OR REPLACE INTO transfers VALUES(1,?)', JSON.stringify(value))
      return value
    }
    const row = this.sql
      .exec<{ settings: string }>('SELECT settings FROM transfers WHERE id=1')
      .toArray()[0]
    const settings = row && JSON.parse(row.settings)
    return validSettings(settings) ? settings : defaults
  }

  acquire(id: string, path: string) {
    const now = Date.now()
    this.sql.exec('DELETE FROM leases WHERE until<=?', now)
    for (const lock of this.sql.exec<{ path: string }>('SELECT path FROM leases')) {
      if (
        !path ||
        !lock.path ||
        path === lock.path ||
        path.startsWith(lock.path + '/') ||
        lock.path.startsWith(path + '/')
      )
        return false
    }
    this.sql.exec('INSERT INTO leases VALUES(?,?,?)', id, path, now + 600_000)
    return true
  }
  release(id: string) {
    this.sql.exec('DELETE FROM leases WHERE id=?', id)
  }

  attempt(ip: string) {
    this.sql.exec('DELETE FROM attempts WHERE until <= ?', Date.now())
    const { n } = this.sql
      .exec<{ n: number }>(
        'INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(ip) DO UPDATE SET n=n+1 RETURNING n',
        ip,
        Date.now() + 60_000,
      )
      .one()
    return n <= 15
  }
  login(id: string, uid: string) {
    this.sql.exec('DELETE FROM sessions WHERE until<=?', Date.now())
    this.sql.exec('INSERT INTO sessions VALUES(?,?,?)', id, uid, Date.now() + 86_400_000)
  }
  valid(id: string) {
    return (
      this.sql
        .exec(
          "SELECT 1 FROM sessions WHERE id=? AND until>? AND (uid='admin' OR EXISTS(SELECT 1 FROM users WHERE users.uid=sessions.uid))",
          id,
          Date.now(),
        )
        .toArray().length > 0
    )
  }
  logout(id: string) {
    this.sql.exec('DELETE FROM sessions WHERE id=?', id)
  }
  private user(email: string) {
    return this.sql.exec<Account>('SELECT * FROM users WHERE email=?', email).toArray()[0] ?? null
  }
  private createUser(u: Account) {
    return (
      this.sql.exec('INSERT OR IGNORE INTO users VALUES(?,?,?,?)', u.email, u.hash, u.created, u.uid)
        .rowsWritten > 0
    )
  }
  // Run slow password derivations in the object rather than consuming the
  // HTTP Worker's smaller CPU budget. Never send a stored hash to clients.
  async register(email: string, password: string) {
    return this.createUser({
      email,
      hash: await hashPassword(password),
      created: Date.now(),
      uid: crypto.randomUUID(),
    })
  }
  async authenticate(email: string, password: string) {
    const account =
      this.user(email) ?? (email !== email.toLowerCase() ? this.user(email.toLowerCase()) : null)
    if (!account) {
      await hashPassword(password)
      return null
    }
    if (!(await matches(password, account.hash))) return null
    if (!account.hash.includes('$')) {
      this.sql.exec('UPDATE users SET hash=? WHERE uid=?', await hashPassword(password), account.uid)
    }
    return { uid: account.uid, email: account.email }
  }
  createKey(k: AgentKey) {
    this.sql.exec(
      'INSERT INTO agents VALUES(?,?,?,?,?,?)',
      k.id,
      k.name,
      k.hash,
      k.scopes,
      k.created,
      k.expires,
    )
  }
  scopes(hash: string) {
    return (
      this.sql
        .exec<{ scopes: string }>(
          'SELECT scopes FROM agents WHERE hash=? AND (expires IS NULL OR expires>?)',
          hash,
          Date.now(),
        )
        .toArray()[0]
        ?.scopes.split(',') ?? []
    )
  }
  private createLink(l: Link) {
    this.sql.exec(
      'INSERT OR IGNORE INTO links VALUES(?,?,?,?,?,?,?,?,?,?)',
      l.id,
      l.path,
      l.version,
      l.size,
      l.kind,
      l.hash,
      l.created,
      l.expires,
      l.views,
      l.downloads,
    )
  }
  async addLink(link: Omit<Link, 'hash'>, password: string) {
    this.createLink({ ...link, hash: password ? await hashPassword(password) : null })
  }
  async checkLinkPassword(id: string, password: string) {
    const hash = this.sql
      .exec<{ hash: string }>('SELECT hash FROM links WHERE id=?', id)
      .toArray()[0]?.hash
    if (!hash || !(await matches(password, hash))) return false
    if (!hash.includes('$'))
      this.sql.exec('UPDATE links SET hash=? WHERE id=?', await hashPassword(password), id)
    return true
  }
  async link(id: string, view: boolean) {
    // Serve a warm share page with just one RPC, including its counter.
    if (!(await this.hydrate())) return 'importing' as const
    const link = this.sql.exec<Link>('SELECT * FROM links WHERE id=?', id).toArray()[0]
    if (!link) return null
    if (view && link.kind === 'share' && (link.expires === null || link.expires > Date.now()))
      this.count(id, 'views')
    const { hash, ...info } = link
    return { ...info, protected: !!hash }
  }
  count(id: string, field: 'views' | 'downloads') {
    this.ctx.storage.transactionSync(() => {
      if (this.sql.exec(`UPDATE links SET ${field}=${field}+1 WHERE id=?`, id).rowsWritten)
        this.sql.exec(`UPDATE totals SET ${field}=${field}+1 WHERE id=1`)
    })
  }
  stats() {
    return this.sql
      .exec('SELECT (SELECT count(*) FROM links) AS links,views,downloads FROM totals WHERE id=1')
      .one()
  }
  list(table: 'users' | 'agents' | 'links', offset: number) {
    const query = {
      users: 'SELECT email,created FROM users ORDER BY created DESC,email',
      agents: 'SELECT id,name,scopes,created,expires FROM agents ORDER BY created DESC,id',
      links:
        'SELECT id,path,size,kind,hash IS NOT NULL AS protected,created,expires,views,downloads FROM links ORDER BY created DESC,id',
    }[table]
    const items = this.sql.exec(query + ' LIMIT 51 OFFSET ?', offset).toArray()
    return { items: items.slice(0, 50), more: items.length > 50 }
  }
  revoke(table: 'users' | 'agents' | 'links', id: string) {
    const query = {
      users: 'DELETE FROM users WHERE email=?',
      agents: 'DELETE FROM agents WHERE id=?',
      links: 'DELETE FROM links WHERE id=?',
    }[table]
    return this.sql.exec(query, id).rowsWritten > 0
  }
}
