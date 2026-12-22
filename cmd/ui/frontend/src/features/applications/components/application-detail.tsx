import { useState, useEffect } from 'react'
import { ArrowLeft, History, Package } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { DetailRow, DetailSection } from '@/shared/components/details'
import { formatTime } from '@/shared/lib/date'
import { statusText } from '@/shared/lib/status'
import type { AppEvent, ManagedApp } from '@/types'
import { api } from '@/lib/backend'
import { applicationEventLabel, isOutcomeEvent, sourceName } from '../model'
import { AppIcon, AppStatus } from './app-icon'

export function ApplicationDetail({
  app,
  checked,
  back,
}: {
  app: ManagedApp
  checked?: string
  back: () => void
}) {
  const [events, setEvents] = useState<AppEvent[]>()
  const [error, setError] = useState('')
  useEffect(() => {
    let active = true
    api
      .events(app.release_id)
      .then((items) => {
        if (active) {
          setEvents(items ?? [])
          setError('')
        }
      })
      .catch((reason) => {
        if (active) setError(String(reason))
      })
    return () => {
      active = false
    }
  }, [app.release_id, checked])
  return (
    <article className="flex-1 overflow-y-auto [overflow-wrap:anywhere]">
      <div className="sticky top-0 z-10 flex items-center justify-between border-b bg-card px-3 py-2">
        <Button size="sm" variant="ghost" className="text-[13px] text-muted-foreground" onClick={back}>
          <ArrowLeft /> Applications
        </Button>
        <AppStatus app={app} />
      </div>
      <div className="grid gap-6 p-5">
        <header className="flex items-center gap-4">
          <AppIcon app={app} size={48} />
          <div>
            <h1 className="text-xl font-semibold tracking-tight">{app.display_name}</h1>
            <p className="text-muted-foreground">
              {[app.publisher, app.version].filter(Boolean).join(' · ')}
            </p>
          </div>
        </header>
        {app.last_error && (
          <p className="rounded-md border border-destructive/25 bg-destructive/5 p-3 text-destructive">
            {app.last_error}
          </p>
        )}
        <DetailSection title="Application details" icon={Package}>
          <dl>
            <DetailRow label="Requested action">
              <span className="capitalize">{app.desired_action}</span>
            </DetailRow>
            <DetailRow label="Detected on device">{statusText[app.detected_status]}</DetailRow>
            <DetailRow label="Last checked">{formatTime(app.last_checked_at)}</DetailRow>
            <DetailRow label="Installed by client">
              {app.installed_by_client_at ? formatTime(app.installed_by_client_at) : 'No record'}
            </DetailRow>
            <DetailRow label="Installer">
              {sourceName(app.installer_type)}{' '}
              {app.winget_id && <code className="select-all text-xs">{app.winget_id}</code>}
            </DetailRow>
            <DetailRow label="Release ID">
              <code className="select-all text-xs">{app.release_id}</code>
            </DetailRow>
          </dl>
        </DetailSection>
        <DetailSection title="Recent events" icon={History}>
          {error ? (
            <p role="alert" className="py-2 text-destructive">
              {error}
            </p>
          ) : !events?.length ? (
            <p className="py-2 text-muted-foreground">
              {events ? 'No events recorded yet.' : 'Loading events…'}
            </p>
          ) : (
            <ol className="ml-1.5 border-l">
              {events.map((event) => (
                <li key={event.id} className="relative py-2 pl-4">
                  <span
                    className="absolute top-3.5 -left-1 size-[7px] rounded-full bg-current ring-4 ring-card"
                    data-state={
                      isOutcomeEvent(event.event_type)
                        ? 'success'
                        : event.event_type.endsWith('_failed')
                          ? 'error'
                          : 'unknown'
                    }
                  />
                  <strong className="font-medium">{applicationEventLabel(event.event_type)}</strong>
                  <p className="text-xs text-muted-foreground">
                    {formatTime(event.created_at)} · {event.source}
                  </p>
                  {event.message && <p className="mt-1 text-muted-foreground">{event.message}</p>}
                </li>
              ))}
            </ol>
          )}
        </DetailSection>
      </div>
    </article>
  )
}
