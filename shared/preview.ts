// The Worker and both file viewers must agree on which formats can be opened.
const textTypes = new Set(
  (
    'txt md markdown json jsonl js jsx ts tsx css scss html htm xml yaml yml ini conf toml sh bash ' +
    'py java c cpp h hpp go rs sql log csv tsv srt vtt vue php rb swift kt lua ps1 bat env'
  ).split(' '),
)

export function previewFormat(path: string) {
  const name = path.slice(path.lastIndexOf('/') + 1)
  const ext = name.includes('.') ? name.slice(name.lastIndexOf('.') + 1).toLowerCase() : ''
  if (/^(png|jpe?g|gif|webp|avif|bmp|ico|svg)$/.test(ext)) return { kind: 'image', ext } as const
  if (/^(mp4|webm|ogv|mov)$/.test(ext)) return { kind: 'video', ext } as const
  if (/^(mp3|wav|ogg|flac|m4a|aac|opus)$/.test(ext)) return { kind: 'audio', ext } as const
  if (ext === 'pdf') return { kind: 'pdf', ext } as const
  if (ext === 'doc' || ext === 'docx' || textTypes.has(ext)) {
    const mib = ext === 'doc' || ext === 'docx' ? 12 : ext === 'md' || ext === 'markdown' ? 1 : 2
    return { kind: 'document', ext, limit: mib * 1024 * 1024 } as const
  }
  return null
}
