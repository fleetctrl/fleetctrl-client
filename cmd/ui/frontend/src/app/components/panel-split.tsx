import { useLayoutEffect, useRef, useState, type ReactNode } from 'react'

export function PanelSplit({ children, panels }: { children: ReactNode; panels?: ReactNode }) {
  const container = useRef<HTMLDivElement>(null)
  const [preferred, setPreferred] = useState<number>()
  const [bounds, setBounds] = useState({ min: 23, max: 45 })
  useLayoutEffect(() => {
    const observer = new ResizeObserver(([entry]) => {
      // Keep at least 282px for sync events and 367px for the application list.
      const min = Math.max(23, Math.ceil(28200 / window.innerWidth))
      const max = Math.min(45, Math.floor((100 * (entry.contentRect.width - 375)) / window.innerWidth))
      setBounds({ min, max: Math.max(min, max) })
    })
    observer.observe(container.current!)
    return () => observer.disconnect()
  }, [])
  const clamp = (value: number) => Math.min(bounds.max, Math.max(bounds.min, value))
  const width = clamp(preferred ?? 29)
  const resize = (value: number) => setPreferred(clamp(value))
  return (
    <div className="flex min-h-0 min-w-0" ref={container}>
      {children}
      {panels && (
        <>
          <div
            role="separator"
            aria-label="Resize device panels"
            aria-orientation="vertical"
            aria-valuenow={width}
            aria-valuemin={bounds.min}
            aria-valuemax={bounds.max}
            tabIndex={0}
            title="Drag to resize · Double-click to reset"
            className="group grid w-2 shrink-0 cursor-col-resize touch-none place-items-center select-none"
            onDoubleClick={() => setPreferred(undefined)}
            onPointerDown={(e) => e.currentTarget.setPointerCapture(e.pointerId)}
            onPointerMove={(e) => {
              if (e.currentTarget.hasPointerCapture(e.pointerId))
                resize(Math.round((100 * (window.innerWidth - 12 - e.clientX)) / window.innerWidth))
            }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowLeft') resize(width + 1)
              else if (e.key === 'ArrowRight') resize(width - 1)
              else if (e.key === 'Enter') setPreferred(undefined)
              else return
              e.preventDefault()
            }}
          >
            <span className="h-10 w-0.5 rounded-full bg-input group-hover:bg-primary group-active:bg-primary" />
          </div>
          <div className="grid min-h-0 max-w-[calc(100%-375px)] shrink-0" style={{ width: width + 'vw' }}>
            {panels}
          </div>
        </>
      )}
    </div>
  )
}
