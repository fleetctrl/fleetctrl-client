import { AlertCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'

interface ServiceErrorProps {
  title?: string
  message: string
  onRetry: () => void
}

export function ServiceError({
  title = 'FleetCtrl service is unavailable',
  message,
  onRetry,
}: ServiceErrorProps) {
  return (
    <div
      role="alert"
      className="flex w-full min-w-0 flex-wrap items-center gap-3 rounded-lg border border-destructive/30 bg-destructive/5 p-4 text-sm"
    >
      <AlertCircle className="size-5 shrink-0 text-destructive" />
      <div className="min-w-48 flex-1">
        <strong className="block font-semibold">{title}</strong>
        <span className="mt-1 block break-words text-muted-foreground">{message}</span>
      </div>
      <Button variant="outline" size="sm" onClick={onRetry}>
        Try again
      </Button>
    </div>
  )
}
