import { useEffect, useState } from 'react'
import * as Menu from '@radix-ui/react-dropdown-menu'
import { Circle, Laptop, Moon, Sun, SunMoon } from 'lucide-react'

import { Button } from '@/components/ui/button'
import {
  WindowSetDarkTheme,
  WindowSetLightTheme,
  WindowSetSystemDefaultTheme,
} from '../../../wailsjs/runtime/runtime'

const options = [
  { value: 'light', label: 'Light', icon: Sun, apply: WindowSetLightTheme },
  { value: 'dark', label: 'Dark', icon: Moon, apply: WindowSetDarkTheme },
  { value: 'system', label: 'System', icon: Laptop, apply: WindowSetSystemDefaultTheme },
]

const storageKey = 'fleetctrl-theme'

function initialTheme() {
  try {
    return options.find((option) => option.value === localStorage.getItem(storageKey)) ?? options[2]
  } catch {
    return options[2]
  }
}

export function ThemeSwitcher() {
  const [theme, setTheme] = useState(initialTheme)
  const Icon = theme.value === 'system' ? SunMoon : theme.icon

  useEffect(() => {
    const system = matchMedia('(prefers-color-scheme: dark)')
    const update = () =>
      document.documentElement.classList.toggle(
        'dark',
        theme.value === 'dark' || (theme.value === 'system' && system.matches),
      )
    if ('runtime' in window) theme.apply()
    update()
    system.addEventListener('change', update)
    return () => system.removeEventListener('change', update)
  }, [theme])

  function select(value: string) {
    const option = options.find((item) => item.value === value)
    if (!option) return
    setTheme(option)
    try {
      if (value === 'system') localStorage.removeItem(storageKey)
      else localStorage.setItem(storageKey, value)
    } catch {
      /* Continue with an in-memory preference. */
    }
  }

  return (
    <Menu.Root>
      <Menu.Trigger asChild>
        <Button aria-label="Change theme" variant="ghost" size="icon" className="text-muted-foreground">
          <Icon className="size-[18px]" />
        </Button>
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Content
          align="end"
          sideOffset={4}
          className="z-50 min-w-32 rounded-md border bg-popover p-1 text-popover-foreground shadow-md"
        >
          <Menu.RadioGroup value={theme.value} onValueChange={select}>
            {options.map(({ value, label, icon: ThemeIcon }) => (
              <Menu.RadioItem
                key={value}
                value={value}
                className="relative flex cursor-pointer items-center gap-2 rounded-sm py-1.5 pr-3 pl-8 text-sm outline-none focus:bg-accent focus:text-accent-foreground"
              >
                <Menu.ItemIndicator className="absolute left-3">
                  <Circle className="size-2 fill-current" />
                </Menu.ItemIndicator>
                <ThemeIcon size={16} className="text-muted-foreground" />
                {label}
              </Menu.RadioItem>
            ))}
          </Menu.RadioGroup>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  )
}
