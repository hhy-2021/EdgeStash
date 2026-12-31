import cfb from 'cfb'

export function fixture(flags, invalid = false) {
  const doc = Buffer.alloc(4096)
  const table = Buffer.alloc(64)
  const first = 'First \x13HYPERLINK "https://example.invalid"\x14'
  const second = '中文\x15\r第二段'
  doc.writeUInt16LE(0xa5ec, 0)
  doc.writeUInt16LE(0xc1, 2)
  doc.writeUInt16LE(flags, 10)
  doc.writeUInt32LE(first.length + second.length, 0x4c)
  doc.writeUInt32LE(4, 0x1a2)
  doc.writeUInt32LE(37, 0x1a6)
  doc.write(first, 1024, 'latin1')
  doc.write(second + '页脚', 2048, 'utf16le')
  table[4] = 1 // optional Prc
  table.writeUInt16LE(1, 5)
  table[8] = 2 // Pcdt
  table.writeUInt32LE(28, 9)
  table.writeUInt32LE(first.length, 17)
  table.writeUInt32LE(first.length + second.length + 2, 21)
  table.writeUInt32LE(0x40000000 | (1024 * 2), 27)
  table.writeUInt32LE(invalid ? doc.length : 2048, 35)
  const c = cfb.utils.cfb_new()
  cfb.utils.cfb_add(c, 'WordDocument', doc)
  cfb.utils.cfb_add(c, flags & 0x200 ? '1Table' : '0Table', table)
  return cfb.write(c, { type: 'buffer' })
}
