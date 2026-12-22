import { useState, type RefObject } from 'react'
import { ArrowDown, ArrowUp, ChevronRight, PackageOpen, Search, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { formatRelativeTime, formatTime } from '@/shared/lib/date'
import type { ManagedApp } from '@/types'
import { appStatus, searchApplications, sourceName } from '../model'
import { AppIcon, AppStatus } from './app-icon'

const sorts = {
  display_name: 'Name',
  status: 'Status',
  desired_action: 'Requested action',
  last_checked_at: 'Last checked',
}
type Sort = keyof typeof sorts
const collator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' })

interface ApplicationsPageProps {
  apps: ManagedApp[]
  title: string
  total: number
  query: string
  setQuery: (query: string) => void
  input: RefObject<HTMLInputElement | null>
  onOpen: (app: ManagedApp) => void
  reset: () => void
}

export function ApplicationsPage({
  apps,
  title,
  total,
  query,
  setQuery,
  input,
  onOpen,
  reset,
}: ApplicationsPageProps) {
  const [sort, setSort] = useState<Sort>('display_name')
  const [descending, setDescending] = useState(false)
  const value = (app: ManagedApp) => (sort === 'status' ? appStatus(app) : (app[sort] ?? ''))
  const rows = searchApplications(apps, query).sort(
    (a, b) => (descending ? -1 : 1) * collator.compare(value(a), value(b)),
  )
  const Direction = descending ? ArrowDown : ArrowUp
  return (
    <div className="@container flex h-full flex-col">
      <header className="flex items-center gap-2 px-4 pt-4 pb-3">
        <h1 className="flex-1 truncate text-base font-semibold tracking-tight">{title}</h1>
        <select
          aria-label="Sort applications by"
          value={sort}
          onChange={(e) => setSort(e.target.value as Sort)}
          className="max-w-[35%] [field-sizing:content] cursor-pointer rounded bg-card py-1 text-xs text-muted-foreground"
        >
          {Object.entries(sorts).map(([field, label]) => (
            <option key={field} value={field}>
              {label}
            </option>
          ))}
        </select>
        <Button
          size="icon"
          variant="ghost"
          className="size-7 text-muted-foreground"
          aria-label={descending ? 'Sort ascending' : 'Sort descending'}
          title={descending ? 'Sort ascending' : 'Sort descending'}
          onClick={() => setDescending(!descending)}
        >
          <Direction />
        </Button>
      </header>
      <div className="mx-4 mb-3 flex h-9 shrink-0 items-center gap-2 rounded-md border bg-muted/75 px-2.5 text-muted-foreground focus-within:ring-2 focus-within:ring-ring/50">
        <Search size={16} />
        <input
          ref={input}
          aria-label="Search applications"
          className="min-w-0 flex-1 text-foreground outline-none"
          placeholder="Search applications…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Escape') setQuery('')
            if (e.key === 'Enter' && rows.length) onOpen(rows[0])
          }}
        />
        {query ? (
          <button
            aria-label="Clear search"
            onClick={() => {
              setQuery('')
              input.current?.focus()
            }}
          >
            <X size={15} />
          </button>
        ) : (
          <kbd>Ctrl F</kbd>
        )}
      </div>
      <div
        className="min-h-0 flex-1 overflow-y-auto border-t"
        key={JSON.stringify([title, query, sort, descending])}
      >
        {rows.map((app) => (
          <button
            key={app.release_id}
            className="group flex w-full items-center gap-3 border-b border-border/65 px-4 py-3 text-left hover:bg-muted focus-visible:bg-accent focus-visible:outline-none"
            onClick={() => onOpen(app)}
          >
            <AppIcon app={app} size={34} />
            <span className="min-w-0 flex-1">
              <span className="block truncate font-medium" title={app.display_name}>
                {app.display_name}
              </span>
              <span className="mt-0.5 block truncate text-xs text-muted-foreground">
                {[app.publisher || sourceName(app.installer_type), app.version].filter(Boolean).join(' · ')}
              </span>
            </span>
            <span
              className="hidden text-xs text-muted-foreground @min-[520px]:block"
              title={'Last checked: ' + formatTime(app.last_checked_at)}
            >
              {formatRelativeTime(app.last_checked_at)}
            </span>
            <span className="flex w-26 justify-end">
              <AppStatus app={app} />
            </span>
            <ChevronRight className="size-3.5 text-muted-foreground/60 group-hover:text-primary" />
          </button>
        ))}
        {!rows.length && (
          <div className="flex h-full flex-col items-center justify-center gap-2 p-4 text-center text-muted-foreground">
            <PackageOpen className="mb-1 size-7" strokeWidth={1.4} />
            <h2 className="font-medium text-foreground">
              {total ? 'No matching applications' : 'No applications assigned'}
            </h2>
            {total ? (
              <Button variant="link" size="sm" onClick={reset}>
                Show all applications
              </Button>
            ) : (
              <p>Assignments from Hub will appear here after sync.</p>
            )}
          </div>
        )}
      </div>
      <footer className="flex items-center justify-between border-t bg-muted/50 px-4 py-2 text-xs text-muted-foreground">
        <span>
          {rows.length === total ? total : rows.length + ' of ' + total}{' '}
          {total === 1 ? 'application' : 'applications'}
        </span>
        <span className="hidden @min-[520px]:block">
          <kbd>Ctrl</kbd> + <kbd>Tab</kbd> Switch tabs
        </span>
      </footer>
    </div>
  )
}
