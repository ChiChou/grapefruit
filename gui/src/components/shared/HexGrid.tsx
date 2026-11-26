import { Loading } from "@/components/shared/Loading";
import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
  type WheelEvent as ReactWheelEvent,
} from 'react'
import {
  clampRow,
  formatByte,
  formatFileSize,
  normalizeSelection,
  offsetWidth,
  printableByte,
  type ByteSource,
  type Selection,
} from "@/lib/hex"
import { parse, type Draft } from "@/lib/hex-edit"

const ROW_HEIGHT = 22
const DEFAULT_VISIBLE_ROWS = 20

type HexViewerProps = {
  source: ByteSource
  modified?: Draft
  onByteChange?: (offset: number, before: number, after: number) => void
  onPasteBytes?: (offset: number, bytes: Uint8Array) => void
  onEditError?: (message: string) => void
  stride: number
  base?: string
  selection: Selection | null
  onSelectionChange: (selection: Selection | null) => void
}

export type HexViewerHandle = {
  jumpToOffset: (offset: number) => void
}

function rowIndices(firstRow: number, count: number, totalRows: number) {
  const length = Math.max(0, Math.min(count, totalRows - firstRow))
  return Array.from({ length }, (_, index) => firstRow + index)
}

export const HexViewer = forwardRef<HexViewerHandle, HexViewerProps>(
  function HexViewer({ source, modified, onByteChange, onPasteBytes, onEditError, selection, onSelectionChange, stride, base = "0" }, ref) {
  const viewportRef = useRef<HTMLDivElement>(null)
  const gridRef = useRef<HTMLDivElement>(null)
  const wheelRemainderRef = useRef(0)
  const pendingFocusRef = useRef<number | null>(null)
  const representationRef = useRef("hex")
  const [nibble, setNibble] = useState<number | null>(null)
  const editable = !!onByteChange
  useEffect(() => { setNibble(null) }, [editable, selection?.focus])
  const scrollbarPointerRef = useRef<number | null>(null)
  const [firstRow, setFirstRow] = useState(0)
  const [visibleRows, setVisibleRows] = useState(DEFAULT_VISIBLE_ROWS)
  const [windowStart, setWindowStart] = useState(0)
  const [windowBytes, setWindowBytes] = useState<Uint8Array>(new Uint8Array())
  const [loadError, setLoadError] = useState('')
  const [dragging, setDragging] = useState(false)
  const previousStride = useRef(stride)
  const previousRows = useRef(visibleRows)

  const totalRows = Math.ceil(source.size / stride)
  const maxFirstRow = Math.max(0, totalRows - visibleRows)
  const safeFirstRow = clampRow(firstRow, totalRows, visibleRows)
  const selectionRange = normalizeSelection(selection)
  const addressWidth = Math.max(offsetWidth(source.size), (BigInt(base) + BigInt(source.size)).toString(16).length)
  const address = (offset: number) => (BigInt(base) + BigInt(offset)).toString(16).toUpperCase().padStart(addressWidth, "0")

  useLayoutEffect(() => {
    const previous = previousRows.current
    previousRows.current = visibleRows
    if (visibleRows >= previous || !selection) return
    const focus = Math.floor(selection.focus / stride)
    setFirstRow((row) => focus >= row && focus < row + previous
      ? clampRow(Math.max(row, focus - visibleRows + 1), totalRows, visibleRows)
      : row)
  }, [visibleRows, selection, stride, totalRows])

  useLayoutEffect(() => {
    const previous = previousStride.current
    if (previous === stride) return
    previousStride.current = stride
    setFirstRow((row) => {
      let next = Math.floor(row * previous / stride)
      const focus = selection?.focus
      if (focus !== undefined && focus >= row * previous && focus < (row + visibleRows) * previous) {
        const target = Math.floor(focus / stride)
        if (target >= next + visibleRows) next = target - visibleRows + 1
      }
      return clampRow(next, totalRows, visibleRows)
    })
  }, [stride, totalRows, visibleRows, selection?.focus])

  const moveToRow = useCallback(
    (nextRow: number | ((current: number) => number)) => {
      setFirstRow((current) => {
        const candidate =
          typeof nextRow === 'function' ? nextRow(current) : nextRow
        return clampRow(candidate, totalRows, visibleRows)
      })
    },
    [totalRows, visibleRows],
  )

  useEffect(() => {
    const viewport = viewportRef.current
    if (!viewport) return

    const resize = () => {
      if (!viewport.clientHeight) return
      const nextRows = Math.max(1, Math.floor(viewport.clientHeight / ROW_HEIGHT))
      setVisibleRows(nextRows)
    }
    resize()

    const observer = new ResizeObserver(resize)
    observer.observe(viewport)
    return () => observer.disconnect()
  }, [])

  useEffect(() => {
    let cancelled = false
    const start = safeFirstRow * stride
    const length = Math.min(source.size - start, visibleRows * stride)

    void source
      .read(start, Math.max(0, length))
      .then((bytes) => {
        if (cancelled) return
        setWindowStart(start)
        setWindowBytes(bytes)
        setLoadError('')
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          setLoadError(
            error instanceof Error
              ? error.message
              : 'Unable to read this byte window.',
          )
        }
      })

    return () => {
      cancelled = true
    }
  }, [safeFirstRow, source, visibleRows, stride])

  const requestedWindowStart = safeFirstRow * stride
  const requestedWindowLength = Math.max(
    0,
    Math.min(source.size - requestedWindowStart, visibleRows * stride),
  )
  const focusedByte = selection && selection.focus >= requestedWindowStart && selection.focus < requestedWindowStart + requestedWindowLength
    ? selection.focus : requestedWindowStart
  const loading =
    windowStart !== requestedWindowStart ||
    windowBytes.length !== requestedWindowLength

  useImperativeHandle(
    ref,
    () => ({
      jumpToOffset(offset) {
        if (source.size === 0) return
        setNibble(null)
        const safeOffset = Math.min(source.size - 1, Math.max(0, offset))
        moveToRow(Math.floor(safeOffset / stride))
        onSelectionChange({ anchor: safeOffset, focus: safeOffset })
        representationRef.current = "hex"
        pendingFocusRef.current = safeOffset
      },
    }),
    [moveToRow, onSelectionChange, source.size, stride],
  )

  useEffect(() => {
    const target = pendingFocusRef.current
    if (target === null || loading) return
    const button = gridRef.current?.querySelector<HTMLButtonElement>(
      `[data-byte-index="${target}"][data-representation="${representationRef.current}"]`,
    )
    if (button) {
      button.focus({ preventScroll: true })
      pendingFocusRef.current = null
    }
  }, [loading, safeFirstRow, windowBytes, selection])

  useEffect(() => {
    if (!dragging) return
    const stopDragging = () => setDragging(false)
    window.addEventListener('pointerup', stopDragging, { once: true })
    window.addEventListener('pointercancel', stopDragging, { once: true })
    return () => {
      window.removeEventListener('pointerup', stopDragging)
      window.removeEventListener('pointercancel', stopDragging)
    }
  }, [dragging])

  const ensureVisible = useCallback(
    (byteIndex: number) => {
      const targetRow = Math.floor(byteIndex / stride)
      setFirstRow((current) => {
        if (targetRow < current) return targetRow
        if (targetRow >= current + visibleRows) {
          return targetRow - visibleRows + 1
        }
        return current
      })
    },
    [visibleRows, stride],
  )

  const selectByte = useCallback(
    (byteIndex: number, extend: boolean) => {
      if (extend && selection) {
        onSelectionChange({ anchor: selection.anchor, focus: byteIndex })
      } else {
        onSelectionChange({ anchor: byteIndex, focus: byteIndex })
      }
    },
    [onSelectionChange, selection],
  )

  const handleByteKeyDown = (
    event: KeyboardEvent<HTMLButtonElement>,
    byteIndex: number,
    byte: number,
    representation: "hex" | "ascii",
  ) => {
    if (event.altKey || event.nativeEvent.isComposing) return
    representationRef.current = representation
    if (onByteChange && !event.ctrlKey && !event.metaKey) {
      const hex = representation === "hex" && /^[0-9a-f]$/i.test(event.key)
      const ascii = representation === "ascii" && event.key.length === 1 && event.key.charCodeAt(0) >= 32 && event.key.charCodeAt(0) <= 126
      if (hex || ascii) {
        event.preventDefault()
        event.stopPropagation()
        const low = nibble === byteIndex
        const after = ascii ? event.key.charCodeAt(0) : low ? (byte & 0xf0) | parseInt(event.key, 16) : (parseInt(event.key, 16) << 4) | (byte & 0x0f)
        onByteChange(byteIndex, byte, after)
        setNibble(hex && !low ? byteIndex : null)
        if (ascii || low) {
          const next = Math.min(source.size - 1, byteIndex + 1)
          selectByte(next, false)
          pendingFocusRef.current = next
          ensureVisible(next)
        }
        return
      }
    }
    let target: number | null = null
    const rowStart = Math.floor(byteIndex / stride) * stride

    switch (event.key) {
      case 'ArrowLeft':
        target = byteIndex - 1
        break
      case 'ArrowRight':
        target = byteIndex + 1
        break
      case 'ArrowUp':
        target = byteIndex - stride
        break
      case 'ArrowDown':
        target = byteIndex + stride
        break
      case 'PageUp':
        target = byteIndex - visibleRows * stride
        break
      case 'PageDown':
        target = byteIndex + visibleRows * stride
        break
      case 'Home':
        target = event.ctrlKey || event.metaKey ? 0 : rowStart
        break
      case 'End':
        target =
          event.ctrlKey || event.metaKey
            ? source.size - 1
            : Math.min(source.size - 1, rowStart + stride - 1)
        break
      default:
        return
    }

    event.preventDefault()
    event.stopPropagation()
    target = Math.min(source.size - 1, Math.max(0, target))
    setNibble(null)
    selectByte(target, event.shiftKey)
    pendingFocusRef.current = target
    ensureVisible(target)
  }

  const handleWheel = (event: ReactWheelEvent<HTMLDivElement>) => {
    if (event.ctrlKey || Math.abs(event.deltaX) > Math.abs(event.deltaY)) return
    event.stopPropagation()
    const lineDelta =
      event.deltaMode === 1
        ? event.deltaY
        : event.deltaMode === 2
          ? event.deltaY * visibleRows
          : event.deltaY / ROW_HEIGHT

    wheelRemainderRef.current += lineDelta
    const wholeRows = Math.trunc(wheelRemainderRef.current)
    if (wholeRows === 0) return

    wheelRemainderRef.current -= wholeRows
    moveToRow((current) => current + wholeRows)
  }

  const rows = useMemo(
    () => rowIndices(safeFirstRow, visibleRows, totalRows),
    [safeFirstRow, totalRows, visibleRows],
  )

  const isSelected = (byteIndex: number) =>
    selectionRange !== null &&
    byteIndex >= selectionRange.start &&
    byteIndex <= selectionRange.end

  const scrollbarProgress =
    maxFirstRow === 0 ? 0 : Math.min(1, safeFirstRow / maxFirstRow)
  const scrollbarThumbPercent = Math.max(
    5,
    Math.min(100, totalRows === 0 ? 100 : (visibleRows / totalRows) * 100),
  )

  const moveScrollbarToPointer = (
    event: PointerEvent<HTMLDivElement>,
  ) => {
    if (maxFirstRow === 0) return
    const bounds = event.currentTarget.getBoundingClientRect()
    const trackInset = 8
    const ratio = Math.min(
      1,
      Math.max(
        0,
        (event.clientY - bounds.top - trackInset) /
          (bounds.height - trackInset * 2),
      ),
    )
    moveToRow(Math.round(ratio * maxFirstRow))
  }

  const handleScrollbarKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    switch (event.key) {
      case 'ArrowUp':
        moveToRow((row) => row - 1)
        break
      case 'ArrowDown':
        moveToRow((row) => row + 1)
        break
      case 'PageUp':
        moveToRow((row) => row - visibleRows)
        break
      case 'PageDown':
        moveToRow((row) => row + visibleRows)
        break
      case 'Home':
        moveToRow(0)
        break
      case 'End':
        moveToRow(maxFirstRow)
        break
      default:
        return
    }
    event.preventDefault()
  }

  const renderByteButton = (
    byteIndex: number,
    byte: number,
    representation: 'hex' | 'ascii',
  ) => {
    byte = modified?.get(byteIndex)?.after ?? byte
    const selected = isSelected(byteIndex)
    const edgeClassNames = selected
      ? [
          !isSelected(byteIndex - stride) && ' selection-edge-top',
          !isSelected(byteIndex + stride) && ' selection-edge-bottom',
          (byteIndex % stride === 0 || !isSelected(byteIndex - 1)) &&
            ' selection-edge-left',
          (byteIndex % stride === stride - 1 ||
            !isSelected(byteIndex + 1)) &&
            ' selection-edge-right',
        ].filter(Boolean).join('')
      : ''

    return (
      <button
        aria-label={`${representation === 'hex' ? 'Hex byte' : 'ASCII byte'} ${address(byteIndex)}: ${formatByte(byte)}`}
        aria-selected={selected}
        className={`byte${modified?.has(byteIndex) ? " is-modified" : ""} byte--${representation}${selected ? ` is-selected${edgeClassNames}` : ''}`}
        data-byte-index={byteIndex}
        data-representation={representation}
        data-editing={!!onByteChange && focusedByte === byteIndex ? (nibble === byteIndex ? "low" : "high") : undefined}
        key={`${representation}-${byteIndex}`}

        onClick={(event) => { if (event.detail === 0) selectByte(byteIndex, event.shiftKey) }}
        onKeyDown={(event) => handleByteKeyDown(event, byteIndex, byte, representation)}
        onPaste={(event) => {
          if (!onPasteBytes) return
          event.preventDefault()
          event.stopPropagation()
          try {
            const text = event.clipboardData.getData("text/plain")
            if (text.length > 196608) throw new Error("Paste at most 64 KiB at a time.")
            if (representation === "ascii" && !/^[\x20-\x7e\r\n\t]+$/.test(text)) throw new Error("Paste ASCII text or use hexadecimal bytes.")
            const bytes = representation === "hex" ? parse(text) : Uint8Array.from(text, (char) => char.charCodeAt(0))
            const range = normalizeSelection(selection)
            const start = range?.length && range.length > 1 ? range.start : byteIndex
            if (range && range.length > 1 && bytes.length !== range.length) throw new Error(`Paste exactly ${range.length} bytes for this selection.`)
            setNibble(null)
            onPasteBytes(start, bytes)
          } catch (error) { onEditError?.(error instanceof Error ? error.message : String(error)) }
        }}
        onPointerDown={(event: PointerEvent<HTMLButtonElement>) => {
          if (event.button !== 0) return
          setNibble(null)
          setDragging(true)
          selectByte(byteIndex, event.shiftKey)
        }}
        onPointerEnter={() => {
          if (!dragging || !selection) return
          onSelectionChange({ anchor: selection.anchor, focus: byteIndex })
        }}
        role="gridcell"
        tabIndex={representation === "hex" && focusedByte === byteIndex ? 0 : -1}
        title={`Offset 0x${address(byteIndex)} · ${byte}`}
        type="button"
      >
        {representation === 'hex' ? formatByte(byte) : printableByte(byte)}
      </button>
    )
  }

  return (
    <section className="hex-viewer" aria-label="Hex viewer" style={{ "--hex-stride": stride, "--hex-address": `${addressWidth + 2}ch` } as React.CSSProperties}>
      <div className="viewer-status">
        <span>
          Rows {totalRows === 0 ? 0 : safeFirstRow + 1}–
          {Math.min(totalRows, safeFirstRow + visibleRows)} of {totalRows.toLocaleString()}
        </span>
        <span>{formatFileSize(source.size)}</span>

      </div>

      <div className="hex-layout">
        <div
          className="hex-table-scroll"
          onWheel={handleWheel}
          ref={gridRef}
          role="grid"
          aria-label={`${source.name} bytes`}
          aria-rowcount={totalRows}
          aria-colcount={stride * 2 + 1}
          aria-multiselectable="true"
          aria-readonly={!onByteChange}
        >
          <div className="hex-header" role="row">
            <div className="offset-cell offset-cell--header" role="columnheader">
              Offset
            </div>
            <div className="hex-columns" role="presentation">
              {Array.from({ length: stride }, (_, column) => (
                <span key={column} role="columnheader">
                  {formatByte(column)}
                </span>
              ))}
            </div>
            <div className="ascii-title" role="columnheader">
              ASCII
            </div>
          </div>

          <div className="hex-viewport" ref={viewportRef} aria-busy={loading}>
            {loading && !loadError && <Loading className="absolute inset-x-0 top-0 z-10 bg-background/90" />}
            {loadError && (
              <div className="viewer-error" role="alert">
                {loadError}
              </div>
            )}
            {rows.map((row) => {
              const rowOffset = row * stride
              const rowLength = Math.min(stride, source.size - rowOffset)
              const bytes = Array.from({ length: rowLength }, (_, column) => {
                const byteIndex = rowOffset + column
                return {
                  byteIndex,
                  value: windowBytes[byteIndex - windowStart],
                }
              })

              return (
                <div className="hex-row" key={row} role="row" aria-rowindex={row + 1}>
                  <div className="offset-cell" role="rowheader">
                    {address(rowOffset)}
                  </div>
                  <div className="hex-bytes" role="presentation">
                    {bytes.map(({ byteIndex, value }) =>
                      value === undefined ? (
                        <span className="byte-placeholder" key={byteIndex}>
                          ··
                        </span>
                      ) : (
                        renderByteButton(byteIndex, value, 'hex')
                      ),
                    )}
                  </div>
                  <div className="ascii-bytes" role="presentation">
                    {bytes.map(({ byteIndex, value }) =>
                      value === undefined
                        ? null
                        : renderByteButton(byteIndex, value, 'ascii'),
                    )}
                  </div>
                </div>
              )
            })}
            {source.size === 0 && <div className="empty-buffer">This file is empty.</div>}
          </div>
        </div>

        <div className="row-scrollbar" aria-label="Row navigation">
          <button
            aria-label="Previous row"
            disabled={safeFirstRow === 0}
            onClick={() => moveToRow((row) => row - 1)}
            type="button"
          >
            ↑
          </button>
          <div
            aria-label="First visible row"
            aria-orientation="vertical"
            aria-valuemax={maxFirstRow}
            aria-valuemin={0}
            aria-valuenow={safeFirstRow}
            aria-valuetext={`Row ${safeFirstRow + 1} of ${totalRows}`}
            className="row-scroll-track"
            onKeyDown={handleScrollbarKeyDown}
            onPointerDown={(event) => {
              scrollbarPointerRef.current = event.pointerId
              event.currentTarget.setPointerCapture(event.pointerId)
              moveScrollbarToPointer(event)
            }}
            onPointerMove={(event) => {
              if (scrollbarPointerRef.current === event.pointerId) {
                moveScrollbarToPointer(event)
              }
            }}
            onPointerCancel={() => { scrollbarPointerRef.current = null }}
            onPointerUp={(event) => {
              scrollbarPointerRef.current = null
              event.currentTarget.releasePointerCapture(event.pointerId)
            }}
            role="scrollbar"
            tabIndex={0}
          >
            <span
              aria-hidden="true"
              className="row-scroll-thumb"
              style={{
                height: `${scrollbarThumbPercent}%`,
                top: `${scrollbarProgress * (100 - scrollbarThumbPercent)}%`,
              }}
            />
          </div>
          <button
            aria-label="Next row"
            disabled={safeFirstRow === maxFirstRow}
            onClick={() => moveToRow((row) => row + 1)}
            type="button"
          >
            ↓
          </button>
        </div>
      </div>
    </section>
  )
  },
)
