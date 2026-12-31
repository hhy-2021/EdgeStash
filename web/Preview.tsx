import { useEffect, useState } from 'react'
import { FileQuestion, LoaderCircle, Music2 } from 'lucide-react'
import { previewFormat } from '../shared/preview'
import './preview.css'

type Props = { name: string; size: number; url: string }
type Content = { type: 'text' | 'html' | 'error'; value: string }

const MiB = 1024 * 1024

function Notice({ text }: { text: string }) {
  return (
    <div className="es-preview-notice" role="status">
      <FileQuestion size={34} strokeWidth={1.5} aria-hidden />
      <strong>{text}</strong>
      <span>可下载后在本地打开</span>
    </div>
  )
}

// Never render user-supplied HTML, styles, active links or remote resources.
async function documentHtml(html: string, embeddedImages = false): Promise<Content> {
  const { default: purifier } = await import('dompurify')
  const value = purifier.sanitize(html, {
    ALLOWED_TAGS: [
      'h1',
      'h2',
      'h3',
      'h4',
      'h5',
      'h6',
      'p',
      'br',
      'b',
      'i',
      's',
      'u',
      'em',
      'del',
      'sub',
      'sup',
      'strong',
      'ol',
      'ul',
      'li',
      'code',
      'pre',
      'blockquote',
      'hr',
      'table',
      'thead',
      'tbody',
      'tr',
      'td',
      'th',
      ...(embeddedImages ? ['img'] : []),
    ],
    ALLOWED_ATTR: embeddedImages ? ['alt', 'src', 'rowspan', 'colspan'] : [],
    ALLOW_DATA_ATTR: false,
    ALLOW_ARIA_ATTR: false,
  })
  return { type: 'html', value }
}

async function docx(bytes: ArrayBuffer): Promise<Content> {
  const [{ unzipSync, zipSync }, { default: mammoth }] = await Promise.all([
    import('fflate'),
    import('mammoth'),
  ])
  // Bound expansion first and pass only the inspected data to the document parser.
  let expanded = 0
  let count = 0
  const files = unzipSync(new Uint8Array(bytes), {
    filter({ name, originalSize, size }) {
      expanded += Math.max(size, originalSize)
      if (++count > 1024 || expanded > 32 * MiB || originalSize > 12 * MiB) {
        throw new RangeError()
      }
      return /\.(xml|rels|png|jpe?g|gif|webp)$/i.test(name)
    },
  })
  let imageBudget = 16 * MiB
  const result = await mammoth.convertToHtml(
    { arrayBuffer: zipSync(files, { level: 0 }).slice().buffer },
    {
      externalFileAccess: false,
      includeEmbeddedStyleMap: false,
      convertImage: mammoth.images.imgElement(async (image) => {
        if (imageBudget <= 0 || !/^image\/(png|jpeg|gif|webp)$/i.test(image.contentType)) {
          throw new Error('跳过图片')
        }
        const data = await image.readAsBase64String()
        imageBudget -= data.length
        if (imageBudget < 0) throw new Error('跳过图片')
        return { src: `data:${image.contentType};base64,${data}` }
      }),
    },
  )
  return documentHtml(result.value, true)
}

// Change whitespace only. Re-serializing a parsed object can round large IDs,
// drop duplicate keys or reorder numeric keys.
function prettyJson(source: string) {
  try {
    JSON.parse(source)
    let depth = 0
    let budget = 6 * MiB
    return source.replace(/"(?:[^"\\]|\\.)*"|\s+|\{\s*\}|\[\s*\]|[{}\[\],:]/g, (token) => {
      if (token.startsWith('"')) return token
      if (token === ':') return ': '
      if (token.length > 1 || /\s/.test(token)) return token.replace(/\s/g, '')
      const close = token === '}' || token === ']'
      if (close) depth--
      else if (token !== ',') depth++
      budget -= 1 + depth * 2
      if (depth > 64 || budget < 0) throw new RangeError()
      const newline = '\n' + '  '.repeat(depth)
      return close ? newline + token : token + newline
    })
  } catch {
    return source
  }
}

async function format(ext: string, bytes: ArrayBuffer): Promise<Content> {
  if (ext === 'docx') return docx(bytes)
  if (ext === 'doc') {
    const { legacyDoc } = await import('./legacyDoc')
    return { type: 'text', value: await legacyDoc(bytes) }
  }
  const value = decodeText(bytes)
  if (ext === 'md' || ext === 'markdown') {
    const { Marked } = await import('marked')
    const parser = new Marked({ renderer: { html: () => '', image: () => '〔图片〕' } })
    return documentHtml(await parser.parse(value))
  }
  return { type: 'text', value: ext === 'json' ? prettyJson(value) : value }
}

function decodeText(bytes: ArrayBuffer) {
  const [first, second] = new Uint8Array(bytes, 0, Math.min(bytes.byteLength, 2))
  if (first === 0xff && second === 0xfe) return new TextDecoder('utf-16le').decode(bytes)
  if (first === 0xfe && second === 0xff) return new TextDecoder('utf-16be').decode(bytes)
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    // Older Chinese Windows text editors often save TXT files as GBK.
    return new TextDecoder('gb18030').decode(bytes)
  }
}

class PreviewError extends Error {}

async function load(url: string, ext: string, limit: number, signal: AbortSignal): Promise<Content> {
  const response = await fetch(url, { signal })
  if (!response.ok || !response.body) {
    const problem = await response.json().catch(() => null)
    throw new PreviewError(problem?.error || '无法读取此文件')
  }
  // The object could have been replaced since the file listing was loaded.
  const reader = response.body.getReader()
  const chunks: BlobPart[] = []
  let length = 0
  while (true) {
    const { done, value } = await reader.read()
    if (done) break
    length += value.byteLength
    if (length > limit) {
      await reader.cancel()
      throw new RangeError()
    }
    chunks.push(value)
  }
  return format(ext, await new Blob(chunks).arrayBuffer())
}

function DocumentPreview({ ext, url, limit }: { ext: string; url: string; limit: number }) {
  const [content, setContent] = useState<Content>()
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    load(url, ext, limit, signal)
      .then((result) => {
        if (!signal.aborted) setContent(result)
      })
      .catch((error) => {
        if (!signal.aborted)
          setContent({
            type: 'error',
            value:
              error instanceof RangeError
                ? '文件过大或内容过于复杂'
                : error instanceof PreviewError
                  ? error.message
                  : ext === 'doc'
                    ? '无法读取此 DOC 文件，请确认文档未加密且为 Word 97–2003 格式'
                    : '无法读取此文件',
          })
      })
    return () => controller.abort()
  }, [ext, url, limit])

  if (!content)
    return (
      <div className="es-preview-notice" role="status">
        <LoaderCircle size={24} className="es-preview-spinner" aria-hidden />
        正在加载预览…
      </div>
    )
  if (content.type === 'error') return <Notice text={content.value} />
  if (!content.value) return <Notice text="没有可预览的内容" />
  return (
    <div className="es-preview-scroll" tabIndex={0} role="region" aria-label="文档内容">
      {content.type === 'html' ? (
        <article dangerouslySetInnerHTML={{ __html: content.value }} />
      ) : (
        <pre>{content.value}</pre>
      )}
    </div>
  )
}

function Viewer({ name, size, url }: Props) {
  const [failed, setFailed] = useState(false)
  const fail = () => setFailed(true)
  const format = previewFormat(name)
  if (failed) return <Notice text="浏览器无法显示此文件" />
  if (size === 0) return <Notice text="文件为空" />
  // SVG stays in an image element and retains the server's sandbox headers.
  if (format?.kind === 'image') {
    return <img src={url} alt={name} onError={fail} />
  }
  if (format?.kind === 'video') {
    return <video src={url} controls playsInline preload="metadata" onError={fail} />
  }
  if (format?.kind === 'audio') {
    return (
      <div className="es-preview-audio">
        <Music2 size={48} strokeWidth={1.5} aria-hidden />
        <audio src={url} controls preload="metadata" onError={fail} />
      </div>
    )
  }
  if (format?.kind === 'pdf' && navigator.pdfViewerEnabled !== false) {
    return <iframe src={url} title={name} referrerPolicy="no-referrer" />
  }
  if (format?.kind === 'document') {
    const { ext, limit } = format
    if (size > limit) return <Notice text={`该格式仅支持预览 ${limit / MiB} MiB 以内的文件`} />
    return <DocumentPreview ext={ext} url={url} limit={limit} />
  }
  return <Notice text="暂不支持预览这种文件" />
}

export default function Preview(props: Props) {
  return (
    <div className="es-preview">
      <Viewer key={props.url} {...props} />
    </div>
  )
}
