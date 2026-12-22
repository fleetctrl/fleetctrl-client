import type { Overview, SyncRun } from '@/types'

export function recentRuns(overview?: Overview) {
  if (!overview) return []
  if (overview.recent_runs?.length) return overview.recent_runs
  // Older services send only these pointers, which can refer to the same run.
  const runs = [overview.current_run, overview.last_attempt, overview.last_success, overview.last_error]
  const unique = new Map<string, SyncRun>()
  for (const run of runs) if (run) unique.set(run.id, run)
  return [...unique.values()].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
}
