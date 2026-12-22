import { expect, it } from 'vitest'
import type { Overview, SyncRun } from '@/types'
import { recentRuns } from './activity'

const success: SyncRun = {
  id: 'a',
  kind: 'device',
  status: 'success',
  trigger: 'manual',
  created_at: '2026-01-01T10:00:00Z',
}
const failed: SyncRun = { ...success, id: 'b', status: 'error', created_at: '2026-01-01T11:00:00Z' }
const overview: Overview = {
  service_available: true,
  service_version: '1',
  server_url: '',
  checked_at: '',
  last_success: success,
  last_error: failed,
  last_attempt: failed,
}

it('deduplicates older service responses in chronological order, newest first', () => {
  expect(recentRuns(overview)).toEqual([failed, success])
  expect(recentRuns(undefined)).toEqual([])
})

it('uses the bounded history supplied by the service', () => {
  expect(recentRuns({ ...overview, recent_runs: [failed] })).toEqual([failed])
})
