import { useState } from 'react'
import type { ManagedApp } from '@/types'
import { statusText } from '@/shared/lib/status'
import { appStatus } from '../model'

const colors = ['#d47029', '#3682d6', '#6951bf', '#198670', '#c94d5e', '#526076', '#3862c0', '#a64892']

export function AppIcon({ app, size = 32 }: { app: ManagedApp; size?: number }) {
  const [failedIcon, setFailedIcon] = useState<string>()
  const icon = app.icon_file_id
  if (icon && icon !== failedIcon) {
    return (
      <img
        alt=""
        className="shrink-0 object-contain"
        width={size}
        height={size}
        loading="lazy"
        src={`/app-icons/${encodeURIComponent(icon)}`}
        onError={() => setFailedIcon(icon)}
      />
    )
  }
  const name = app.display_name.trim()
  const color = colors[Array.from(name).reduce((hash, c) => (hash * 31 + c.charCodeAt(0)) | 0, 0) & 7]
  return (
    <span
      aria-hidden
      className="app-icon"
      style={{ width: size, height: size, fontSize: size * 0.52, backgroundColor: color }}
    >
      {Array.from(name)[0]?.toUpperCase() || '?'}
    </span>
  )
}

export function AppStatus({ app }: { app: ManagedApp }) {
  const status = appStatus(app)
  return (
    <span data-state={status} className="state flex shrink-0 items-center gap-2 text-xs">
      <span className="size-1.5 rounded-full bg-current" />
      {statusText[status] ?? status}
    </span>
  )
}
