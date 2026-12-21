import { useEffect, useRef, useState, type ReactNode } from 'react'
import { ArrowRight, ExternalLink, KeyRound, LoaderCircle, Monitor, ShieldCheck } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { api } from '@/lib/backend'
import type { EnrollmentStatus } from '@/types'

import { ServiceError } from './service-error'

export function EnrollmentGate({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<EnrollmentStatus>()
  const [serviceError, setServiceError] = useState('')
  const [retry, setRetry] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [url, setUrl] = useState<string>()
  const [useKey, setUseKey] = useState(false)
  const [key, setKey] = useState('')
  const requested = useRef('')

  const connected = status?.phase === 'enrolled'
  useEffect(() => {
    if (connected || busy) return
    let disposed = false
    let timer: number
    const refresh = async () => {
      try {
        const next = await api.enrollment()
        if (disposed) return
        setServiceError('')
        setStatus(next)
        if (next.phase === 'pending' && next.attempt && requested.current === next.attempt) {
          requested.current = ''
          void api.openEnrollment(next.attempt).catch(() => setError('Open the link below in a trusted browser.'))
        }
      } catch (reason) {
        if (!disposed) setServiceError(String(reason))
      }
      if (!disposed) timer = window.setTimeout(refresh, 1000)
    }
    void refresh()
    return () => {
      disposed = true
      window.clearTimeout(timer)
    }
  }, [busy, connected, retry])

  async function perform(action: () => Promise<void>) {
    setBusy(true)
    setError('')
    try {
      await action()
    } catch (reason) {
      setError(String(reason))
    } finally {
      setBusy(false)
    }
  }

  if (connected) return children
  if (serviceError) return <ServiceError message={serviceError} onRetry={() => setRetry(n => n + 1)} />
  if (!status) return <div className="grid h-screen place-items-center"><LoaderCircle className="size-5 animate-spin" /></div>

  const address = url ?? status.server_url
  const active = ['starting', 'pending', 'saving'].includes(status.phase)
  const inputStyle = 'h-10 w-full rounded-md border bg-background px-3 text-sm outline-none focus:ring-2 focus:ring-ring'

  return (
    <main className="grid h-screen place-items-center overflow-auto p-6">
      <section className="w-full max-w-[29rem] rounded-lg border bg-card p-7 text-sm shadow-sm">
        <div className="mb-6 flex items-center justify-between gap-3 text-xs">
          <strong>FleetCtrl</strong>
          <span className="flex min-w-0 items-center gap-2 text-muted-foreground">
            <Monitor className="size-4 shrink-0" /><span className="truncate">{status.name}</span>
          </span>
        </div>
        <h1 className="mb-2 text-xl font-semibold tracking-tight">
          {status.phase === 'pending' && status.can_manage ? 'Approve this computer' : 'Connect this computer'}
        </h1>
        {!status.can_manage ? (
          <>
            <p className="mb-5 text-muted-foreground">A Windows administrator must authorize setup on this computer.</p>
            <Button className="w-full gap-2" disabled={busy} onClick={() => void perform(api.elevate)}>
              <ShieldCheck /> Continue as administrator
            </Button>
          </>
        ) : active ? (
          <div className="space-y-4">
            {status.phase === 'pending' ? (
              <>
                <p className="text-muted-foreground">Sign in to Hub as an administrator. Verify the computer name above and enter this code.</p>
                <div className="rounded-md border bg-muted p-4 text-center">
                  <strong className="select-all text-2xl tracking-widest">{status.user_code}</strong>
                  {status.expires_at && <p className="mt-1 text-xs text-muted-foreground">Valid until {new Date(status.expires_at).toLocaleTimeString()}</p>}
                </div>
                <Button className="w-full gap-2" disabled={busy} onClick={() => void perform(() => api.openEnrollment(status.attempt!))}>
                  Open browser <ExternalLink />
                </Button>
                <p className="select-all break-all text-xs text-muted-foreground">{status.verification_uri}</p>
              </>
            ) : (
              <p className="flex items-center gap-2 break-all text-muted-foreground"><LoaderCircle className="size-4 shrink-0 animate-spin" />{status.server_url}</p>
            )}
            {status.phase !== 'saving' && <Button variant="outline" className="w-full" disabled={busy} onClick={() => void perform(() => api.cancelEnrollment(status.attempt!))}>Cancel</Button>}
          </div>
        ) : (
          <form className="space-y-4" onSubmit={event => {
            event.preventDefault()
            void perform(async () => {
              const next = await api.enroll(address.trim(), useKey ? key.trim() : '')
              setKey('')
              requested.current = next.attempt ?? ''
              setStatus(next)
            })
          }}>
            <p className="text-muted-foreground">{useKey ? 'Use the enrollment key provided by your administrator.' : 'Enter your Hub address, then sign in as an administrator in your browser.'}</p>
            <label className="grid gap-1.5 text-xs">Hub URL
              <input className={inputStyle} value={address} required placeholder="https://fleet.example.com" onChange={event => setUrl(event.target.value)} />
            </label>
            {useKey && <label className="grid gap-1.5 text-xs">Enrollment key
              <input className={inputStyle} type="password" autoComplete="off" required value={key} onChange={event => setKey(event.target.value)} />
            </label>}
            <Button className="w-full gap-2" disabled={busy || !address.trim() || (useKey && !key.trim())}>
              {useKey ? 'Connect with key' : 'Continue in browser'} <ArrowRight />
            </Button>
            <Button type="button" className="w-full gap-2" variant="outline" disabled={busy} onClick={() => { setKey(''); setUseKey(!useKey); setError('') }}>
              {useKey ? <><ExternalLink /> Sign in with browser</> : <><KeyRound /> Use enrollment key</>}
            </Button>
          </form>
        )}
        {(error || status.message) && <p role="alert" className="mt-4 break-words text-xs text-destructive">{error || status.message}</p>}
      </section>
    </main>
  )
}
