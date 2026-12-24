import { useEffect, useState, type ReactNode } from 'react'
import {
  ArrowRight,
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  LoaderCircle,
  Globe,
  Check,
  Copy,
  Server,
  ShieldCheck,
} from 'lucide-react'

import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { ThemeSwitcher } from '@/shared/components/theme-switcher'
import { Computer } from '@/shared/components/computer'
import { ClipboardSetText } from '../../../wailsjs/runtime/runtime'
import { Wordmark } from '@/shared/components/wordmark'
import { api } from '@/lib/backend'
import type { EnrollmentStatus } from '@/types'

import { ServiceError } from './service-error'

function SetupLayout({ name, children }: { name?: string; children: ReactNode }) {
  return (
    <main className="grid h-dvh grid-cols-[42%_1fr] gap-2 overflow-y-auto p-2 text-sm">
      <section className="setup-device relative flex flex-col overflow-hidden rounded-xl border border-input/60">
        <header className="flex items-center justify-between p-4">
          <Wordmark />
          <ThemeSwitcher />
        </header>
        <div className="relative my-auto grid justify-items-center gap-8 px-8 py-12">
          <Computer />
          <div className="grid gap-1 text-center">
            <span className="text-[13px] text-muted-foreground">This computer</span>
            <strong className="select-all text-xl font-semibold tracking-tight [overflow-wrap:anywhere]">
              {name || 'Windows PC'}
            </strong>
          </div>
        </div>
        <div className="h-16" />
      </section>
      <section className="workspace-pane flex overflow-y-auto px-10 py-8">
        <div className="m-auto w-full max-w-[360px]">{children}</div>
      </section>
    </main>
  )
}

function CopyButton({
  value,
  label,
  showLabel = false,
}: {
  value: string
  label: string
  showLabel?: boolean
}) {
  const [state, setState] = useState('')
  useEffect(() => {
    if (!state) return
    const timeout = window.setTimeout(() => setState(''), 2000)
    return () => window.clearTimeout(timeout)
  }, [state])
  async function copy() {
    try {
      if ('runtime' in window) {
        if (!(await ClipboardSetText(value))) throw new Error()
      } else await navigator.clipboard.writeText(value)
      setState('Copied')
    } catch {
      setState('Select and copy the text manually.')
    }
  }
  return (
    <div className="flex shrink-0 items-center">
      <Button
        size={showLabel ? 'default' : 'icon'}
        variant={showLabel ? 'outline' : 'ghost'}
        className={showLabel ? 'w-full' : undefined}
        aria-label={label}
        title={state || label}
        onClick={copy}
      >
        {state === 'Copied' ? <Check className="text-success" /> : <Copy />}
        {showLabel && (state === 'Copied' ? state : label)}
      </Button>
      <span
        role="status"
        className={
          state === 'Copied' ? 'sr-only' : 'absolute right-0 top-full bg-card text-xs text-destructive'
        }
      >
        {state}
      </span>
    </div>
  )
}

function Approval({ status }: { status: EnrollmentStatus }) {
  // The service status refreshes once per second while approval is pending.
  const left = Math.max(0, Math.ceil(((status.expires_at ?? 0) - Date.now()) / 1000))
  return (
    <>
      <div className="grid gap-2">
        <div className="relative flex items-center rounded-lg border bg-muted px-3 py-4">
          <strong className="flex-1 select-all text-center font-mono text-3xl tracking-widest">
            {status.user_code}
          </strong>
          {status.user_code && <CopyButton label="Copy code" value={status.user_code} />}
        </div>
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <LoaderCircle className="size-3.5 animate-spin text-primary" />
          Waiting for approval
          {status.expires_at && (
            <span className="ml-auto tabular-nums">
              {left
                ? 'Expires in ' + Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0')
                : 'Expired'}
            </span>
          )}
        </div>
      </div>
      {status.verification_uri && (
        <div className="relative grid gap-3 text-muted-foreground">
          <p className="flex-1 select-all break-all font-mono text-xs">{status.verification_uri}</p>
          <CopyButton showLabel label="Copy approval link" value={status.verification_uri} />
        </div>
      )}
    </>
  )
}

function setupHint(status: EnrollmentStatus, useKey: boolean) {
  if (status.phase === 'unregistered')
    return (
      'Hub no longer recognizes this computer, so synchronization is paused. ' +
      (status.can_manage ? 'Register it again to continue.' : 'Continue as a Windows administrator to register it again.')
    )
  if (!status.can_manage) return 'Continue as a Windows administrator to set up FleetCtrl on this computer.'
  switch (status.phase) {
    case 'pending':
      return 'Open the link here or copy it to a trusted device. Check the computer name in Hub and enter this code.'
    case 'starting':
      return 'Connecting to Hub…'
    case 'saving':
      return 'Saving the device registration…'
    default:
      return useKey
        ? 'Enter the key provided by your administrator.'
        : 'Enter your Hub address, then sign in as an administrator in your browser.'
  }
}

export function EnrollmentGate({ children }: { children: (name: string) => ReactNode }) {
  const [status, setStatus] = useState<EnrollmentStatus>()
  const [serviceError, setServiceError] = useState('')
  const [retry, setRetry] = useState(0)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [url, setUrl] = useState<string>()
  const [useKey, setUseKey] = useState(false)
  const [key, setKey] = useState('')
  const [showKey, setShowKey] = useState(false)

  const connected = status?.phase === 'enrolled'
  useEffect(() => {
    if (busy) return
    let disposed = false
    let timer: number
    // Keep checking after connecting, because Hub can remove the computer later.
    const refresh = async () => {
      try {
        const next = await api.enrollment()
        if (disposed) return
        setServiceError('')
        setStatus(next)
      } catch (reason) {
        if (!disposed) setServiceError(String(reason))
      }
      if (!disposed) timer = window.setTimeout(refresh, connected ? 5000 : 1000)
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

  if (connected) return children(status.name)
  if (serviceError)
    return (
      <SetupLayout>
        <ServiceError message={serviceError} onRetry={() => setRetry((n) => n + 1)} />
      </SetupLayout>
    )
  if (!status)
    return (
      <div className="grid h-dvh place-items-center">
        <LoaderCircle aria-label="Checking enrollment" className="size-5 animate-spin text-primary" />
      </div>
    )

  const address = url ?? status.server_url
  const active = ['starting', 'pending', 'saving'].includes(status.phase)
  const pending = status.phase === 'pending' && status.can_manage
  const inputStyle = 'h-10 rounded-md bg-transparent pl-10 shadow-xs placeholder:text-muted-foreground/85'
  const iconStyle =
    'pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground'

  return (
    <SetupLayout name={status.name}>
      <div className="grid w-full min-w-0 gap-6">
        <div className="grid gap-2">
          <h1 className="text-[26px] font-semibold tracking-[-0.04em]">
            {pending
              ? 'Approve this computer'
              : status.phase === 'unregistered'
                ? 'Register this computer again'
                : 'Connect this computer'}
          </h1>
          <p className="leading-relaxed text-muted-foreground">{setupHint(status, useKey)}</p>
        </div>
        {!status.can_manage ? (
          <Button
            className="h-10 rounded-md font-semibold"
            disabled={busy}
            onClick={() => void perform(api.elevate)}
          >
            <ShieldCheck /> Continue as administrator
          </Button>
        ) : active ? (
          <>
            {pending ? (
              <Approval key={status.attempt} status={status} />
            ) : (
              <p role="status" className="flex items-center gap-2 break-all text-muted-foreground">
                <LoaderCircle className="size-4 shrink-0 animate-spin text-primary" />
                {status.server_url}
              </p>
            )}
            {status.phase !== 'saving' && (
              <div className="flex gap-3">
                <Button
                  variant="outline"
                  disabled={busy}
                  onClick={() => void perform(() => api.cancelEnrollment(status.attempt!))}
                >
                  Cancel
                </Button>
                {pending && (
                  <Button
                    className="flex-1"
                    disabled={busy}
                    onClick={() => void perform(() => api.openEnrollment(status.attempt!))}
                  >
                    Open browser <ExternalLink />
                  </Button>
                )}
              </div>
            )}
          </>
        ) : (
          <form
            className="grid gap-5"
            onSubmit={(event) => {
              event.preventDefault()
              void perform(async () => {
                const next = await api.enroll(address.trim(), useKey ? key.trim() : '')
                setKey('')
                setShowKey(false)
                setStatus(next)
              })
            }}
          >
            <div
              className="grid grid-cols-2 gap-1 rounded-lg bg-secondary/75 p-1"
              role="group"
              aria-label="Connection method"
            >
              {[
                { icon: Globe, label: 'Browser', key: false },
                { icon: KeyRound, label: 'Enrollment key', key: true },
              ].map(({ icon: Icon, label, key }) => (
                <button
                  key={label}
                  type="button"
                  className="flex h-9 items-center justify-center gap-2 rounded-md text-[13px] font-medium text-muted-foreground aria-pressed:bg-card aria-pressed:text-foreground aria-pressed:shadow-sm"
                  aria-pressed={useKey === key}
                  disabled={busy}
                  onClick={() => {
                    if (useKey === key) return
                    setKey('')
                    setShowKey(false)
                    setUseKey(key)
                    setError('')
                  }}
                >
                  <Icon size={16} />
                  {label}
                </button>
              ))}
            </div>
            <div className="grid gap-2">
              <label htmlFor="hub-url" className="font-medium leading-none">
                Hub URL
              </label>
              <div className="relative">
                <Server aria-hidden className={iconStyle} />
                <Input
                  autoFocus
                  id="hub-url"
                  className={inputStyle}
                  value={address}
                  required
                  disabled={busy}
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="https://fleet.example.com"
                  onChange={(event) => setUrl(event.target.value)}
                />
              </div>
            </div>
            {useKey && (
              <div className="grid gap-2">
                <label htmlFor="enrollment-key" className="font-medium leading-none">
                  Enrollment key
                </label>
                <div className="relative">
                  <KeyRound aria-hidden className={iconStyle} />
                  <Input
                    id="enrollment-key"
                    className={inputStyle + ' pr-12'}
                    type={showKey ? 'text' : 'password'}
                    autoComplete="off"
                    spellCheck={false}
                    disabled={busy}
                    placeholder="Enter your enrollment key"
                    required
                    value={key}
                    onChange={(event) => setKey(event.target.value)}
                  />
                  <button
                    type="button"
                    className="absolute inset-y-0 right-0 grid w-12 cursor-pointer place-items-center rounded-md text-muted-foreground hover:text-foreground"
                    aria-label={showKey ? 'Hide key' : 'Show key'}
                    onClick={() => setShowKey(!showKey)}
                  >
                    {showKey ? <EyeOff size={18} /> : <Eye size={18} />}
                  </button>
                </div>
              </div>
            )}
            <div className="grid gap-2">
              <Button
                type="submit"
                className="h-10 rounded-md font-semibold"
                disabled={busy || !address.trim() || (useKey && !key.trim())}
              >
                {useKey ? 'Connect with key' : 'Get approval link'} <ArrowRight className="size-[18px]" />
              </Button>
            </div>
          </form>
        )}
        {(error || status.message) && (
          <p role="alert" className="break-words text-destructive">
            {error || status.message}
          </p>
        )}
      </div>
    </SetupLayout>
  )
}
