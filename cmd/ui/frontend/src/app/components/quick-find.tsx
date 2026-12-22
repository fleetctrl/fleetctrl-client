import { useEffect, useState, useRef } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { ArrowRight, Search, type LucideIcon } from 'lucide-react'
import { AppIcon } from '@/features/applications/components/app-icon'
import { searchApplications } from '@/features/applications/model'
import type { ManagedApp } from '@/types'

export type Command = { label: string; icon: LucideIcon; run: () => void }
interface Props {
  apps: ManagedApp[]
  commands: Command[]
  open: (app: ManagedApp) => void
  dismiss: () => void
}

export function QuickFind({ apps, commands, open, dismiss }: Props) {
  const [query, setQuery] = useState('')
  const [index, setIndex] = useState(0)
  const chosen = useRef(false)
  const current = useRef<HTMLButtonElement>(null)
  const results = [
    ...commands
      .filter((c) => c.label.toLowerCase().includes(query.trim().toLowerCase()))
      .map(({ icon: Icon, label, run }) => ({ label, icon: <Icon size={18} />, hint: 'Action', run })),
    ...searchApplications(apps, query).map((app) => ({
      label: app.display_name,
      icon: <AppIcon app={app} size={22} />,
      hint: app.version,
      run: () => open(app),
    })),
  ]
  const selected = Math.min(index, results.length - 1)
  useEffect(() => {
    current.current?.scrollIntoView({ block: 'nearest' })
  }, [selected, query])
  function choose(i: number) {
    if (!results[i]) return
    chosen.current = true
    dismiss()
    results[i].run()
  }
  return (
    <Dialog.Root
      open
      onOpenChange={(visible) => {
        if (!visible) dismiss()
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-30 bg-black/25 backdrop-blur-[2px]" />
        <Dialog.Content
          onCloseAutoFocus={(e) => {
            if (chosen.current) e.preventDefault()
          }}
          className="fixed top-[17%] left-1/2 z-40 w-[min(90%,520px)] -translate-x-1/2 overflow-hidden rounded-xl border bg-popover shadow-2xl"
          aria-describedby={undefined}
        >
          <Dialog.Title className="sr-only">Quick find</Dialog.Title>
          <div className="flex items-center gap-3 border-b px-4 py-3.5">
            <Search className="size-5 text-muted-foreground" />
            <input
              role="combobox"
              aria-controls="results"
              aria-expanded
              aria-activedescendant={selected >= 0 ? 'result-' + selected : undefined}
              aria-label="Find an application or action"
              placeholder="Find an application or action…"
              className="min-w-0 flex-1 text-[15px] outline-none"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value)
                setIndex(0)
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault()
                  choose(selected)
                }
                if (results.length && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
                  e.preventDefault()
                  setIndex((selected + (e.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length)
                }
              }}
            />
            <Dialog.Close>
              <kbd>Esc</kbd>
            </Dialog.Close>
          </div>
          <div
            role="listbox"
            aria-label="Results"
            id="results"
            className="max-h-[45vh] overflow-y-auto p-1.5 text-sm"
          >
            {results.map(({ label, icon, hint }, i) => (
              <button
                id={'result-' + i}
                key={i}
                role="option"
                aria-selected={selected === i}
                ref={i === selected ? current : null}
                tabIndex={-1}
                onPointerMove={() => setIndex(i)}
                onClick={() => choose(i)}
                className="flex w-full items-center gap-3 rounded-md px-3 py-2 text-left aria-selected:bg-accent aria-selected:text-accent-foreground"
              >
                <span className="grid w-6 place-items-center">{icon}</span>
                <span className="flex-1 truncate">{label}</span>
                <span className="max-w-28 truncate text-xs text-muted-foreground">{hint}</span>
                {i === selected && <ArrowRight size={16} />}
              </button>
            ))}
            {!results.length && <p className="p-6 text-center text-muted-foreground">No results found</p>}
          </div>
          <footer className="flex gap-4 border-t bg-muted px-4 py-2 text-xs text-muted-foreground">
            <span>
              <kbd>↑</kbd> <kbd>↓</kbd> Navigate
            </span>
            <span>
              <kbd>Enter</kbd> Open
            </span>
          </footer>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
