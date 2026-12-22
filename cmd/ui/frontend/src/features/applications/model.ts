import type { ManagedApp } from '@/types'

export const filterLabels = {
  all: 'All applications',
  working: 'In progress',
  error: 'Needs attention',
  installed: 'Installed',
  not_installed: 'Not installed',
}
export type ApplicationFilter = keyof typeof filterLabels
export const applicationFilters = Object.keys(filterLabels) as ApplicationFilter[]

export function filterApplications(applications: ManagedApp[], filter: ApplicationFilter) {
  return applications.filter((app) => {
    if (filter === 'all') return true
    if (filter === 'error') return app.operation_status === 'error' || Boolean(app.last_error)
    if (filter === 'working') return !['idle', 'error'].includes(app.operation_status)
    return app.detected_status === filter
  })
}

export function searchApplications(apps: ManagedApp[], query: string) {
  const match = query.trim().toLowerCase()
  return apps.filter((app) =>
    [
      app.display_name,
      app.publisher,
      app.winget_id,
      app.installer_type,
      app.version,
      app.release_id,
      app.app_id,
    ].some((field) => field?.toLowerCase().includes(match)),
  )
}

export function appStatus(app: ManagedApp) {
  if (app.operation_status !== 'idle') return app.operation_status
  return app.last_error ? 'error' : app.detected_status
}

export function sourceName(value: string) {
  if (value === 'winget') return 'WinGet'
  if (value === 'win32') return 'Win32'
  return value || 'Other'
}

const outcomeEventLabels: Record<string, string> = {
  install_succeeded: 'Installed',
  uninstall_succeeded: 'Removed',
  update_succeeded: 'Updated',
}

const eventLabels: Record<string, string> = {
  ...outcomeEventLabels,
  assigned: 'Application assigned',
  assignment_changed: 'Assignment changed',
  assignment_removed: 'Assignment removed',
  reinstall_requested: 'Reinstall requested',
  detection_installed: 'Installation detected',
  detection_not_installed: 'Application not detected',
  detection_unknown: 'Detection inconclusive',
  install_started: 'Installation started',
  install_failed: 'Installation failed',
  uninstall_started: 'Removal started',
  uninstall_failed: 'Removal failed',
  update_started: 'Update started',
  update_failed: 'Update failed',
}

export function isOutcomeEvent(type: string) {
  return Object.hasOwn(outcomeEventLabels, type)
}

export function applicationEventLabel(type: string) {
  return Object.hasOwn(eventLabels, type) ? eventLabels[type] : type
}
