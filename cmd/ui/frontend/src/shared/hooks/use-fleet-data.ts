import { useCallback, useEffect, useRef, useState } from 'react'

import { api } from '@/lib/backend'
import type { ManagedApp, Overview } from '@/types'

function errorMessage(reason: unknown) {
  return reason instanceof Error ? reason.message : String(reason)
}

export function useFleetData() {
  const [overview, setOverview] = useState<Overview>()
  const [applications, setApplications] = useState<ManagedApp[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [requestingSync, setRequestingSync] = useState(false)
  const request = useRef(0)

  const refresh = useCallback(async () => {
    // A manual refresh can supersede an in-flight poll. Publish the two responses together.
    const id = ++request.current
    try {
      const nextOverview = await api.overview()
      const nextApplications = await api.applications()
      if (id !== request.current) return
      setOverview(nextOverview)
      setApplications(nextApplications ?? [])
      setError('')
    } catch (reason) {
      if (id !== request.current) return
      setError(errorMessage(reason))
      setOverview(undefined)
    } finally {
      if (id === request.current) setLoading(false)
    }
  }, [])

  useEffect(() => {
    let disposed = false
    let timer: number
    const poll = async () => {
      await refresh()
      if (!disposed) timer = window.setTimeout(poll, delay)
    }
    const delay = overview?.current_run ? 1_000 : overview ? 30_000 : 5_000
    timer = window.setTimeout(poll, loading ? 0 : delay)
    return () => {
      disposed = true
      window.clearTimeout(timer)
    }
  }, [refresh, loading, Boolean(overview?.current_run), Boolean(overview)])

  const triggerSync = useCallback(async () => {
    setRequestingSync(true)
    try {
      await api.triggerSync()
      await refresh()
    } catch (reason) {
      setError(errorMessage(reason))
    } finally {
      setRequestingSync(false)
    }
  }, [refresh])

  return {
    applications,
    error,
    loading,
    overview,
    refresh,
    syncing: requestingSync || Boolean(overview?.current_run),
    triggerSync,
  }
}
