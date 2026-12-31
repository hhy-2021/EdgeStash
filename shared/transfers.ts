export const downloadChunkSize = 8 * 1024 * 1024
export const laneModes = ['auto', 1, 4, 8] as const
export type LaneMode = (typeof laneModes)[number]
export type Settings = { upload: LaneMode; download: LaneMode }
export const defaults: Settings = { upload: 'auto', download: 'auto' }

export function validSettings(value: unknown): value is Settings {
  const settings = value as Partial<Settings> | null
  return (
    !!settings &&
    laneModes.some((m) => m === settings.upload) &&
    laneModes.some((m) => m === settings.download)
  )
}
