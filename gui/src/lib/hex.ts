export const BYTES_PER_ROW = 16

export type ByteSource = {
  name: string
  size: number
  read: (offset: number, length: number) => Promise<Uint8Array>
}

export type Selection = {
  anchor: number
  focus: number
}

export type NormalizedSelection = {
  start: number
  end: number
  length: number
}

export type Interpretation = {
  label: string
  value: string
  bytes: number | null
}

export function normalizeSelection(
  selection: Selection | null,
): NormalizedSelection | null {
  if (!selection) return null
  const start = Math.min(selection.anchor, selection.focus)
  const end = Math.max(selection.anchor, selection.focus)
  return { start, end, length: end - start + 1 }
}

export function clampRow(
  row: number,
  totalRows: number,
  visibleRows: number,
): number {
  const lastFirstRow = Math.max(0, totalRows - visibleRows)
  return clampInteger(row, 0, lastFirstRow)
}

export function parseOffset(value: string): number | null {
  const normalized = value.trim().replaceAll('_', '')
  if (!normalized) return null

  const radix = /^0x/i.test(normalized) ? 16 : 10
  const digits = radix === 16 ? normalized.slice(2) : normalized
  const validPattern = radix === 16 ? /^[0-9a-f]+$/i : /^\d+$/
  if (!validPattern.test(digits)) return null

  const parsed = Number.parseInt(digits, radix)
  return Number.isSafeInteger(parsed) ? parsed : null
}

export function formatOffset(value: number, width = 8): string {
  return value.toString(16).toUpperCase().padStart(width, '0')
}

export function offsetWidth(size: number): number {
  return Math.max(8, Math.max(0, size - 1).toString(16).length)
}

export function formatByte(value: number): string {
  return value.toString(16).toUpperCase().padStart(2, '0')
}

export function printableByte(value: number): string {
  return value >= 32 && value <= 126 ? String.fromCharCode(value) : '·'
}

export function formatFileSize(bytes: number): string {
  if (bytes === 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  const unitIndex = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1,
  )
  const value = bytes / 1024 ** unitIndex
  const precision = value >= 100 || unitIndex === 0 ? 0 : value >= 10 ? 1 : 2
  return `${value.toFixed(precision)} ${units[unitIndex]}`
}

function halfToNumber(bits: number): number {
  const sign = bits & 0x8000 ? -1 : 1
  const exponent = (bits >> 10) & 0x1f
  const fraction = bits & 0x03ff

  if (exponent === 0) return sign * 2 ** -14 * (fraction / 1024)
  if (exponent === 0x1f) return fraction === 0 ? sign * Infinity : Number.NaN
  return sign * 2 ** (exponent - 15) * (1 + fraction / 1024)
}

function displayNumber(value: number): string {
  if (Number.isNaN(value)) return 'NaN'
  if (value === Infinity) return '+Infinity'
  if (value === -Infinity) return '-Infinity'
  if (Object.is(value, -0)) return '-0'
  return value.toString()
}

export function interpretBytes(
  selectedBytes: Uint8Array,
  littleEndian: boolean,
): Interpretation[] {
  if (selectedBytes.length === 0) return []

  const padded = new Uint8Array(8)
  padded.set(selectedBytes.subarray(0, 8))
  const view = new DataView(padded.buffer)
  const first = padded[0]
  const utf8 = new TextDecoder('utf-8', { fatal: false })
    .decode(selectedBytes)
    .replaceAll('\u0000', '␀')
    .replaceAll('\n', '↵')
    .replaceAll('\r', '␍')
    .replaceAll('\t', '⇥')

  return [
    {
      label: 'Binary',
      value: Array.from(selectedBytes.subarray(0, 8), (byte) =>
        byte.toString(2).padStart(8, '0'),
      ).join(' '),
      bytes: null,
    },
    { label: 'ASCII / UTF-8', value: utf8 || '—', bytes: null },
    { label: 'Int8', value: String((first << 24) >> 24), bytes: 1 },
    { label: 'Uint8', value: String(first), bytes: 1 },
    {
      label: 'Int16',
      value: String(view.getInt16(0, littleEndian)),
      bytes: 2,
    },
    {
      label: 'Uint16',
      value: String(view.getUint16(0, littleEndian)),
      bytes: 2,
    },
    {
      label: 'Int32',
      value: String(view.getInt32(0, littleEndian)),
      bytes: 4,
    },
    {
      label: 'Uint32',
      value: String(view.getUint32(0, littleEndian)),
      bytes: 4,
    },
    {
      label: 'Int64',
      value: view.getBigInt64(0, littleEndian).toString(),
      bytes: 8,
    },
    {
      label: 'Uint64',
      value: view.getBigUint64(0, littleEndian).toString(),
      bytes: 8,
    },
    {
      label: 'Float16',
      value: displayNumber(halfToNumber(view.getUint16(0, littleEndian))),
      bytes: 2,
    },
    {
      label: 'Float32',
      value: displayNumber(view.getFloat32(0, littleEndian)),
      bytes: 4,
    },
    {
      label: 'Float64',
      value: displayNumber(view.getFloat64(0, littleEndian)),
      bytes: 8,
    },
  ].map((item) => item.bytes && item.bytes > selectedBytes.length ? { ...item, value: '—' } : item)
}

function clampInteger(value: number, minimum: number, maximum: number): number {
  return Math.min(maximum, Math.max(minimum, Math.trunc(value)))
}
