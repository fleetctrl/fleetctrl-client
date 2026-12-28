import { useEffect, useRef } from 'react'
import {
  Boxes,
  CircleCheck,
  CircleDashed,
  CircleAlert,
  Loader,
  Package,
  PanelLeft,
  PanelRight,
  RefreshCw,
  Search,
  X,
  LayoutGrid,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { AppIcon } from '@/features/applications/components/app-icon'
import {
  applicationFilters,
  filterLabels,
  filterApplications,
  sourceName,
  type ApplicationFilter,
} from '@/features/applications/model'
import { Wordmark } from '@/shared/components/wordmark'
import { ThemeSwitcher } from '@/shared/components/theme-switcher'
import type { ManagedApp } from '@/types'

export type Selection = { filter: ApplicationFilter } | { source: string }
const filterIcons = {
  all: LayoutGrid,
  working: Loader,
  error: CircleAlert,
  installed: CircleCheck,
  not_installed: CircleDashed,
}

interface SidebarProps {
  tabs: ManagedApp[]
  current?: ManagedApp
  activate: (id: string) => void
  apps: ManagedApp[]
  selection: Selection
  select: (selection: Selection) => void
  service: string
  commands: () => void
}

export function Sidebar({ apps, selection, select, service, commands, tabs, current, activate }: SidebarProps) {
  const sources = [...new Set(apps.map((app) => app.installer_type))].sort()
  return (
    <aside className="flex min-h-0 flex-col px-2 text-sidebar-foreground">
      <button
        className="rail-button mb-5 border border-input/60 bg-card/55 text-muted-foreground shadow-2xs"
        onClick={commands}
      >
        <Search />
        Quick find<kbd className="ml-auto">Ctrl K</kbd>
      </button>
      <nav aria-label="Filter applications" className="min-h-0 flex-1 overflow-y-auto">
        <h2 className="rail-label">Applications</h2>
        {applicationFilters.map((filter) => {
          const Icon = filterIcons[filter]
          const count = filterApplications(apps, filter).length
          return (
            <button
              key={filter}
              className="rail-button"
              aria-pressed={!current && 'filter' in selection && selection.filter === filter}
              onClick={() => select({ filter })}
            >
              <Icon
                className={
                  count
                    ? {
                        error: 'text-destructive',
                        working: 'text-primary',
                        installed: 'text-success',
                        all: 'text-primary',
                        not_installed: '',
                      }[filter]
                    : ''
                }
              />
              {filterLabels[filter]}
              <span className="count">{count}</span>
            </button>
          )
        })}
        {!!sources.length && <h2 className="rail-label mt-5">Installers</h2>}
        {sources.map((source) => (
          <button
            key={source}
            className="rail-button"
            aria-pressed={!current && 'source' in selection && selection.source === source}
            onClick={() => select({ source })}
          >
            {source === 'winget' ? <Boxes /> : <Package />}
            <span className="truncate">{sourceName(source)}</span>
            <span className="count">{apps.filter((app) => app.installer_type === source).length}</span>
          </button>
        ))}
        {tabs.length > 0 && <h2 className="rail-label mt-5">Open apps</h2>}
        {tabs.map((app) => (
          <button
            key={app.release_id}
            className="rail-button"
            aria-pressed={app === current}
            title={app.display_name}
            onClick={() => activate(app.release_id)}
          >
            <AppIcon app={app} size={16} />
            <span className="truncate">{app.display_name}</span>
          </button>
        ))}
      </nav>
      <footer className="flex items-center justify-between pt-2 pl-2.5">
        <span className="flex items-center gap-2 text-xs">
          <i className="size-1.5 rounded-full bg-current" data-state={service} />
          {service === 'success' ? 'Service running' : service === 'error' ? 'Unavailable' : 'Connecting…'}
        </span>
        <ThemeSwitcher />
      </footer>
    </aside>
  )
}

interface ToolbarProps {
  tabs: ManagedApp[]
  current?: ManagedApp
  activate: (id: string) => void
  close: (id: string) => void
  sidebar: boolean
  toggleSidebar: () => void
  panels: boolean
  togglePanels: () => void
  commands: () => void
  syncing: boolean
  sync?: () => void
}

export function Toolbar({
  tabs,
  current,
  activate,
  close,
  sidebar,
  toggleSidebar,
  panels,
  togglePanels,
  commands,
  syncing,
  sync,
}: ToolbarProps) {
  const selected = useRef<HTMLDivElement>(null)
  useEffect(() => {
    selected.current?.scrollIntoView({ inline: 'nearest', block: 'nearest' })
  }, [current?.release_id, tabs.length, sidebar])
  return (
    <header className="col-span-full flex min-w-0 items-center gap-2">
      <div
        className={sidebar ? 'flex w-[var(--rail)] shrink-0 items-center justify-between pl-3' : 'shrink-0'}
      >
        {sidebar && <Wordmark />}
        <Button
          size="icon"
          variant="ghost"
          aria-label="Toggle sidebar"
          title="Toggle sidebar"
          aria-expanded={sidebar}
          onClick={toggleSidebar}
        >
          <PanelLeft />
        </Button>
      </div>
      {!sidebar && (
        <Button
          size="icon"
          variant="ghost"
          aria-label="Quick find"
          title="Quick find (Ctrl K)"
          onClick={commands}
        >
          <Search />
        </Button>
      )}
      <nav
        aria-label="Open tabs"
        className="flex min-w-0 flex-1 gap-1 overflow-x-auto py-1 [scrollbar-width:thin]"
      >
        <div ref={!current ? selected : null} className="session" data-active={!current}>
          <button onClick={() => activate('')} aria-current={!current ? 'page' : undefined}>
            <LayoutGrid className="size-4 text-primary" />
            Applications
          </button>
        </div>
        {tabs.map((app) => {
          const active = app === current
          return (
            <div key={app.release_id} ref={active ? selected : null} className="session" data-active={active}>
              <button
                aria-current={active ? 'page' : undefined}
                title={app.display_name}
                onClick={() => activate(app.release_id)}
              >
                <AppIcon app={app} size={17} />
                <span className="max-w-32 truncate">{app.display_name}</span>
              </button>
              <button
                aria-label={'Close ' + app.display_name}
                title="Close tab (Ctrl W)"
                onClick={() => close(app.release_id)}
              >
                <X size={14} />
              </button>
            </div>
          )
        })}
      </nav>
      {!sidebar && <ThemeSwitcher />}
      <Button
        size="icon"
        variant="ghost"
        aria-label="Toggle device and sync activity"
        title="Device and sync activity"
        aria-expanded={panels}
        onClick={togglePanels}
      >
        <PanelRight />
      </Button>
      <Button size="sm" className="mr-1 min-w-27 text-[13px]" disabled={!sync} onClick={sync}>
        <RefreshCw className={syncing ? 'animate-spin' : ''} />
        {syncing ? 'Syncing…' : 'Sync now'}
      </Button>
    </header>
  )
}
