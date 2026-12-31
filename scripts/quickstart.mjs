// For a fresh local install. The GitHub button uses wrangler.jsonc directly.
import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
process.chdir(root)
const args = process.argv.slice(2)
const dry = args.length === 1 && args[0] === '--dry-run'
const suffix = randomBytes(5).toString('hex')
const file = dry ? 'wrangler.check-' + suffix + '.jsonc' : 'wrangler.quick.jsonc'

function initialize() {
  const config = JSON.parse(readFileSync('wrangler.jsonc', 'utf8'))
  if (
    !dry &&
    (existsSync('wrangler.local.jsonc') ||
      config.account_id ||
      config.kv_namespaces[0]?.id !== '0'.repeat(32) ||
      config.r2_buckets[0]?.bucket_name !== 'edgestash-files' ||
      config.name !== 'edgestash' ||
      config.route ||
      config.routes)
  ) {
    throw new Error('发现已有部署配置。为避免另建空盘，请使用原来的更新方式，或在全新解压的源码中运行。')
  }
  // A unique Worker gets fresh resources, even if this account already has
  // an edgestash installation. Wrangler writes the new IDs to this file.
  config.name = 'edgestash-' + suffix
  config.kv_namespaces = [{ binding: 'KV_STORE' }]
  config.r2_buckets = [{ binding: 'R2_BUCKET' }]
  delete config.account_id
  delete config.route
  delete config.routes
  writeFileSync(file, JSON.stringify(config, null, 2) + '\n', { flag: 'wx' })
}

function wrangler(command, capture = false) {
  const result = spawnSync(
    process.execPath,
    ['node_modules/wrangler/bin/wrangler.js', ...command, '--config', file],
    {
      stdio: ['inherit', capture ? 'pipe' : 'inherit', 'inherit'],
      env: { ...process.env, WRANGLER_LOAD_DOT_ENV: 'false', WRANGLER_HIDE_BANNER: 'true' },
      encoding: 'utf8',
    },
  )
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error('Cloudflare 操作未完成。请检查上面的提示，保留配置并重试。')
  return result.stdout
}

function main() {
  if (args.length && !dry) throw new Error('仅支持 npm run setup 或 npm run setup -- --dry-run')
  if (dry || !existsSync(file)) initialize()
  if (dry) {
    try {
      wrangler(['deploy', '--dry-run'])
    } finally {
      unlinkSync(file)
    }
    return
  }
  console.log('即将使用 ' + file + ' 发布。请在浏览器中授权自己的 Cloudflare 账号，并确保已开通 R2。')
  wrangler(['deploy'])
  // Keep the password out of source, environment files, arguments and logs.
  // The Worker refuses API access until the secret exists. A rerun can finish
  // a cancelled prompt without rotating an existing password.
  const secrets = JSON.parse(wrangler(['secret', 'list', '--format', 'json'], true))
  if (!secrets.some((s) => s.name === 'ADMIN_PASSWORD')) {
    console.log('请为云盘设置独立的管理员密码。输入时不会显示字符。')
    wrangler(['secret', 'put', 'ADMIN_PASSWORD'])
  }
  console.log(
    '部署完成。打开上方的 workers.dev 地址，选择「管理员」登录。请保留 ' +
      file +
      '，下次在同一目录再次运行即可更新。',
  )
}

try {
  main()
} catch (error) {
  console.error(error.message)
  process.exitCode = 1
}
