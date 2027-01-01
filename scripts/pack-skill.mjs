import { readFileSync, writeFileSync } from 'node:fs'
import { zipSync } from 'fflate'

// Only publish reviewed files. Normalize newlines and timestamps across workstations.
const files = {}
for (const name of [
  'SKILL.md',
  'agents/openai.yaml',
  'scripts/edgestash.py',
  'references/API.md',
  'LICENSE',
]) {
  const path = name === 'LICENSE' ? name : 'skills/edgestash/' + name
  files['edgestash/' + name] = Buffer.from(readFileSync(path, 'utf8').replaceAll('\r\n', '\n'))
}
const zip = zipSync(files, { mtime: new Date(2000, 0, 1), level: 9 })
const output = 'public/edgestash-skill.zip'
if (process.argv.includes('--check')) {
  if (!readFileSync(output).equals(zip)) {
    throw new Error('Agent Skill 下载包与源码不一致，请执行 npm run pack:skill 并提交更新后的 ZIP')
  }
} else {
  writeFileSync(output, zip)
  console.log(output, zip.length, 'bytes')
}
