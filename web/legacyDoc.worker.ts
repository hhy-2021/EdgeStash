import cfbUrl from 'cfb/dist/cfb.min.js?url'

// Use the package's standalone browser build. Its CommonJS export is
// conditional on Node's require and therefore absent in a browser worker.
declare const CFB: typeof import('cfb')
declare function importScripts(url: string): void
importScripts(cfbUrl)

// Keep field results but never include their instructions (e.g. HYPERLINK URLs).
function visibleText(raw: string) {
  let hidden = 0
  const fields: boolean[] = []
  const chunks: string[] = []
  let start = 0
  for (const mark of raw.matchAll(/[\x13-\x15]/g)) {
    if (!hidden) chunks.push(raw.slice(start, mark.index))
    if (mark[0] === '\x13') {
      fields.push(true)
      hidden++
    } else if (mark[0] === '\x14' && fields.at(-1)) {
      fields[fields.length - 1] = false
      hidden--
    } else if (mark[0] === '\x15' && fields.pop()) hidden--
    start = mark.index + 1
    if (fields.length > 128 || chunks.length > 100_000) throw new RangeError()
  }
  if (!hidden) chunks.push(raw.slice(start))
  return chunks
    .join('')
    .replace(/\r\n?|[\v\f]|\x07\x07/g, '\n')
    .replace(/\x07/g, '\t')
    .replace(/\x1e/g, '-')
    .replace(/[\x00-\x08\x0e-\x1f]/g, '')
    .trimEnd()
}

// Word 97–2003, [MS-DOC] §2.4.1 Retrieving Text. Read only the main story
// from the piece table. Scanning raw streams would also show old edits, notes,
// document metadata, or embedded files.
function extract(bytes: ArrayBuffer) {
  const header = new DataView(bytes)
  if (
    bytes.byteLength < 512 ||
    header.getUint32(0) !== 0xd0cf11e0 ||
    header.getUint32(4) !== 0xa1b11ae1 ||
    ![3, 4].includes(header.getUint16(26, true))
  )
    throw new Error()
  const container = CFB.parse(new Uint8Array(bytes))
  function stream(name: string) {
    const entry = CFB.find(container, '/' + name)
    if (!entry?.content || entry.content.length !== entry.size) throw new Error()
    const data = entry.content instanceof Uint8Array ? entry.content : Uint8Array.from(entry.content)
    return new DataView(data.buffer, data.byteOffset, data.byteLength)
  }
  const doc = stream('WordDocument')
  const flags = doc.getUint16(10, true)
  if (doc.getUint16(0, true) !== 0xa5ec || doc.getUint16(2, true) < 0xc1 || flags & 0x8100)
    throw new Error() // Unsupported format or password-protected Word document.
  const length = doc.getUint32(0x4c, true) // FibRgLw97.ccpText
  if (!length) return ''
  if (length > doc.byteLength || length > 6 * 1024 * 1024) throw new RangeError()
  const table = stream(flags & 0x200 ? '1Table' : '0Table')
  let pos = doc.getUint32(0x1a2, true) // FibRgFcLcb97.fcClx
  const end = pos + doc.getUint32(0x1a6, true)
  if (end > table.byteLength) throw new Error()
  // Skip optional formatting records (Prc), then read Pcdt.
  while (pos < end && table.getUint8(pos) === 1) pos += 3 + table.getUint16(pos + 1, true)
  if (pos + 5 > end || table.getUint8(pos) !== 2) throw new Error()
  const size = table.getUint32(pos + 1, true)
  pos += 5
  const count = (size - 4) / 12 // n+1 character positions, then n eight-byte descriptors.
  if (pos + size > end || !Number.isInteger(count) || count < 1 || table.getUint32(pos, true) !== 0)
    throw new Error()
  if (count > 100_000) throw new RangeError()
  const descriptors = pos + (count + 1) * 4
  const ansi = new TextDecoder('windows-1252')
  const unicode = new TextDecoder('utf-16le')
  const chunks: string[] = []
  let cp = 0
  for (let i = 0; i < count && cp < length; i++) {
    const next = Math.min(length, table.getUint32(pos + (i + 1) * 4, true))
    const fc = table.getUint32(descriptors + i * 8 + 2, true)
    const compressed = !!(fc & 0x40000000)
    const offset = (fc & 0x3fffffff) / (compressed ? 2 : 1)
    const byteCount = (next - cp) * (compressed ? 1 : 2)
    if (next <= cp || !Number.isInteger(offset) || offset + byteCount > doc.byteLength) throw new Error()
    const data = new Uint8Array(doc.buffer, doc.byteOffset + offset, byteCount)
    chunks.push((compressed ? ansi : unicode).decode(data))
    cp = next
  }
  if (cp !== length) throw new Error()
  return visibleText(chunks.join(''))
}

self.onmessage = ({ data }: MessageEvent<ArrayBuffer>) => {
  try {
    self.postMessage({ text: extract(data) })
  } catch (error) {
    self.postMessage({ tooLarge: error instanceof RangeError })
  }
}
