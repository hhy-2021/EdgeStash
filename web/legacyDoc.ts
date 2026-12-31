// Keep OLE parsing off the UI thread. A malformed document should not freeze
// the share page, and the parser only receives file bytes, never a share URL.
export async function legacyDoc(bytes: ArrayBuffer): Promise<string> {
  if (bytes.byteLength > 12 * 1024 * 1024) throw new RangeError()
  const worker = new Worker(new URL('./legacyDoc.worker.ts', import.meta.url))
  let timer: number | undefined
  try {
    return await new Promise<string>((resolve, reject) => {
      timer = window.setTimeout(() => reject(new RangeError()), 8000)
      worker.onerror = () => reject(new Error('无法加载 DOC 预览'))
      worker.onmessage = ({ data }) => {
        if (typeof data.text === 'string') resolve(data.text)
        else reject(data.tooLarge ? new RangeError() : new Error('无法解析 DOC 文档'))
      }
      worker.postMessage(bytes, [bytes])
    })
  } finally {
    window.clearTimeout(timer)
    worker.terminate()
  }
}
