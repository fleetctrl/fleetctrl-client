import {
  Activity,
  CircleCheck,
  CircleX,
  CircleAlert,
  LoaderCircle,
  Clock,
  ChevronRight,
  Monitor,
  Maximize2,
  Minimize2,
} from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Computer } from '@/shared/components/computer'
import { formatTime, formatRelativeTime } from '@/shared/lib/date'
import { statusText } from '@/shared/lib/status'
import type { Overview, SyncRun } from '@/types'
import { recentRuns } from '../activity'

const kinds = {
  device: 'Device sync',
  apps_status: 'Application check',
  apps_reconcile: 'Application sync',
  full: 'Full sync',
}
const icons = {
  queued: Clock,
  running: LoaderCircle,
  success: CircleCheck,
  partial: CircleAlert,
  error: CircleX,
  interrupted: CircleAlert,
}
const time = new Intl.DateTimeFormat('en-GB', { timeStyle: 'medium' })

function SyncEntry({ run }: { run: SyncRun }) {
  const Icon = icons[run.status] ?? Clock
  const timestamp = run.started_at ?? run.created_at
  return (
    <details className="group border-b border-border/65">
      <summary className="flex cursor-pointer list-none items-center gap-2.5 px-4 py-2.5 hover:bg-muted">
        <Icon
          className={'size-4 shrink-0 ' + (run.status === 'running' ? 'animate-spin' : '')}
          data-state={run.status}
        />
        <div className="min-w-0 flex-1">
          <p className="truncate font-medium">{kinds[run.kind] ?? run.kind}</p>
          <p className="text-xs text-muted-foreground">
            <span className="capitalize">{run.trigger}</span> ·{' '}
            <span data-state={run.status}>{statusText[run.status] ?? run.status}</span>
          </p>
        </div>
        <time
          title={formatTime(timestamp)}
          dateTime={timestamp}
          className="font-mono text-[11px] text-muted-foreground"
        >
          {time.format(new Date(timestamp))}
        </time>
        <ChevronRight className="size-3.5 text-muted-foreground transition-transform group-open:rotate-90" />
      </summary>
      <div className="space-y-1 bg-muted px-4 py-3 text-xs [overflow-wrap:anywhere]">
        <p>Created {formatTime(run.created_at)}</p>
        {run.started_at && <p>Started {formatTime(run.started_at)}</p>}
        {run.completed_at && <p>Finished {formatTime(run.completed_at)}</p>}
        {run.error_message && <p className="text-destructive">{run.error_message}</p>}
        <code className="block select-all text-[11px] text-muted-foreground">{run.id}</code>
      </div>
    </details>
  )
}

export function DevicePanels({ name, overview }: { name: string; overview?: Overview }) {
  const [expanded, setExpanded] = useState(false)
  const runs = recentRuns(overview)
  const success = overview?.last_success?.completed_at
  const available = overview?.service_available
  const latest = overview?.current_run ?? overview?.last_attempt
  const Expand = expanded ? Minimize2 : Maximize2
  return (
    <aside aria-label="Device and sync activity" className="flex min-h-0 min-w-0 flex-col gap-2">
      {!expanded && (
        <section className="workspace-pane max-h-[52%] shrink-0 overflow-y-auto">
          <h2 className="pane-heading">
            <Monitor />
            This device
          </h2>
          <div className="flex items-center gap-4 px-4 py-4">
            <Computer />
            <div className="min-w-0">
              <h3 className="select-all text-base font-semibold tracking-tight [overflow-wrap:anywhere]">
                {name}
              </h3>
              <p className="mt-1 flex items-center gap-1.5 text-xs" data-state={latest?.status ?? 'unknown'}>
                <i className="size-1.5 rounded-full bg-current" />
                {latest
                  ? 'Sync ' + (statusText[latest.status] ?? latest.status).toLowerCase()
                  : available
                    ? 'Waiting for first sync'
                    : 'Waiting for service'}
              </p>
            </div>
          </div>
          <dl className="grid [&>div]:flex [&>div]:items-baseline [&>div]:justify-between [&>div]:gap-2 [&>div>dd]:text-right [&>div>dd]:text-foreground [&>div>dd]:[overflow-wrap:anywhere] gap-y-2.5 px-4 pb-4 text-xs text-muted-foreground">
            <div>
              <dt className="shrink-0">Hub</dt>
              <dd className="select-all">{overview?.server_url || '—'}</dd>
            </div>
            <div>
              <dt className="shrink-0">Client version</dt>
              <dd className="font-mono">{overview?.service_version || '—'}</dd>
            </div>
            <div>
              <dt className="shrink-0">Last successful sync</dt>
              <dd title={formatTime(success)}>{formatRelativeTime(success)}</dd>
            </div>
          </dl>
        </section>
      )}
      <section className="workspace-pane flex min-h-0 flex-1 flex-col">
        <header className="pane-heading">
          <Activity />
          <h2>Sync activity</h2>
          <Button
            variant="ghost"
            size="icon"
            className="ml-auto size-7 text-muted-foreground"
            aria-label={expanded ? 'Restore device panel' : 'Expand sync activity'}
            onClick={() => setExpanded(!expanded)}
          >
            <Expand className="size-3.5" />
          </Button>
        </header>
        <div className="flex-1 overflow-y-auto">
          {runs.map((run) => (
            <SyncEntry key={run.id} run={run} />
          ))}
          {!runs.length && (
            <p className="p-6 text-center text-muted-foreground">
              {available ? 'No syncs recorded yet.' : 'Waiting for service…'}
            </p>
          )}
        </div>
        {overview && (
          <footer className="border-t bg-muted/50 px-4 py-2 text-xs text-muted-foreground">
            Last checked{' '}
            <time className="float-right font-mono text-[11px]" title={formatTime(overview.checked_at)}>
              {time.format(new Date(overview.checked_at))}
            </time>
          </footer>
        )}
      </section>
    </aside>
  )
}
