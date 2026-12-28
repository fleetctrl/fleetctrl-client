import { useEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import { LayoutGrid, PanelLeft, PanelRight, RefreshCw, Search, X } from 'lucide-react'
import { ApplicationsPage } from '@/features/applications/components/applications-page'
import { ApplicationDetail } from '@/features/applications/components/application-detail'
import { filterApplications, filterLabels, sourceName } from '@/features/applications/model'
import { DevicePanels } from '@/features/overview/components/device-panels'
import { useFleetData } from '@/shared/hooks/use-fleet-data'
import type { ManagedApp } from '@/types'
import { EnrollmentGate } from './components/enrollment-gate'
import { PanelSplit } from './components/panel-split'
import { Sidebar, Toolbar, type Selection } from './components/app-shell'
import { QuickFind, type Command } from './components/quick-find'
import { ServiceError } from './components/service-error'

export default function App() {
  return <EnrollmentGate>{(name) => <Dashboard name={name} />}</EnrollmentGate>
}

function Dashboard({ name }: { name: string }) {
  const { applications, error, loading, overview, refresh, syncing, triggerSync } = useFleetData()
  const [selection, setSelection] = useState<Selection>({ filter: 'all' })
  const [query, setQuery] = useState('')
  const [sidebar, setSidebar] = useState(true)
  const [panels, setPanels] = useState(true)
  const [finding, setFinding] = useState(false)
  const [ids, setIds] = useState<string[]>([])
  const [active, activate] = useState('')
  const input = useRef<HTMLInputElement>(null)
  const byID = new Map(applications.map((app) => [app.release_id, app]))
  const tabs = ids.flatMap((id) => byID.get(id) ?? [])
  const current = byID.get(active)

  // Bind tabs to the latest service snapshot, including removals and reassignment.
  useEffect(() => {
    const live = new Set(applications.map((a) => a.release_id))
    setIds((previous) => previous.filter((id) => live.has(id)))
    activate((previous) => (live.has(previous) ? previous : ''))
    setSelection((s) =>
      'source' in s && !applications.some((a) => a.installer_type === s.source) ? { filter: 'all' } : s,
    )
  }, [applications])

  function open(app: ManagedApp) {
    setIds((prev) => (prev.includes(app.release_id) ? prev : [...prev, app.release_id]))
    activate(app.release_id)
  }
  function close(id: string) {
    if (id === active) activate(ids[ids.indexOf(id) - 1] ?? '')
    setIds((prev) => prev.filter((item) => item !== id))
  }
  function select(next: Selection) {
    activate('')
    setSelection(next)
    setQuery('')
  }
  function search() {
    flushSync(() => activate(''))
    input.current?.select()
  }
  const togglePanels = () => setPanels(!panels)
  const toggleSidebar = () => setSidebar(!sidebar)
  const commands = () => setFinding(true)
  const sync = overview?.service_available && !syncing ? () => void triggerSync() : undefined
  const actions: Command[] = [
    { label: 'Search applications', icon: Search, run: search },
    { label: 'Show all applications', icon: LayoutGrid, run: () => select({ filter: 'all' }) },
    { label: (panels ? 'Hide' : 'Show') + ' device and sync activity', icon: PanelRight, run: togglePanels },
    { label: (sidebar ? 'Hide' : 'Show') + ' sidebar', icon: PanelLeft, run: toggleSidebar },
  ]
  if (sync) actions.unshift({ label: 'Sync now', icon: RefreshCw, run: sync })
  if (current) actions.push({ label: 'Close current tab', icon: X, run: () => close(active) })

  useEffect(() => {
    function shortcut(e: KeyboardEvent) {
      if (e.defaultPrevented || !e.ctrlKey || e.altKey || finding) return
      switch (e.key.toLowerCase()) {
        case 'k':
          commands()
          break
        case 'f':
          search()
          break
        case 'w':
          if (active) close(active)
          break
        case 'tab': {
          const order = ['', ...ids]
          activate(order[(order.indexOf(active) + (e.shiftKey ? -1 : 1) + order.length) % order.length])
          break
        }
        default:
          return
      }
      e.preventDefault()
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  })

  const title = 'filter' in selection ? filterLabels[selection.filter] : sourceName(selection.source)
  const visible =
    'filter' in selection
      ? filterApplications(applications, selection.filter)
      : applications.filter((app) => app.installer_type === selection.source)

  return (
    <div className="workspace" data-sidebar={sidebar}>
      <Toolbar
        {...{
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
        }}
      />
      {sidebar && (
        <Sidebar
          apps={applications}
          {...{ selection, select, commands, tabs, current, activate }}
          service={loading ? 'loading' : overview?.service_available ? 'success' : 'error'}
        />
      )}
      <PanelSplit panels={panels && <DevicePanels name={name} overview={overview} />}>
        <main className="workspace-pane flex flex-1 flex-col">
          {error && (
            <div className="max-h-[45%] overflow-auto p-3">
              <ServiceError
                title={overview ? 'Could not start sync' : undefined}
                message={error}
                onRetry={sync ?? (() => void refresh())}
              />
            </div>
          )}
          {!overview && error && !applications.length ? null : loading ? (
            <div role="status" className="m-auto text-muted-foreground">
              Loading applications…
            </div>
          ) : (
            <>
              <div hidden={!!current} className="min-h-0 flex-1">
                <ApplicationsPage
                  apps={visible}
                  total={applications.length}
                  {...{ title, query, setQuery, input }}
                  onOpen={open}
                  reset={() => select({ filter: 'all' })}
                />
              </div>
              {current && (
                <ApplicationDetail
                  key={current.release_id}
                  app={current}
                  checked={overview?.checked_at}
                  back={() => activate('')}
                />
              )}
            </>
          )}
        </main>
      </PanelSplit>
      {finding && (
        <QuickFind apps={applications} commands={actions} open={open} dismiss={() => setFinding(false)} />
      )}
    </div>
  )
}
