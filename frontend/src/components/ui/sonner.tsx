import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import { Toaster as Sonner, type ToasterProps } from 'sonner'
import { HugeiconsIcon } from '@hugeicons/react'
import {
  Alert02Icon, CheckmarkCircle02Icon, InformationCircleIcon, Loading03Icon,
  MultiplicationSignCircleIcon,
} from '@hugeicons/core-free-icons'

import { getThemeMode, resolvedTheme } from '@/lib/theme'

/*
 * The sonner Toaster. The theme comes from this app's own controller in
 * `lib/theme` (not `next-themes`), which broadcasts `rst-theme-changed` when it
 * flips.
 *
 * It is mounted once, in AppShell. Before it existed the `sonner` toasts the
 * ai-chat block fires (copy, retry, errors) went nowhere: the package was a
 * dependency, the Toaster was never rendered.
 *
 * Portaled to <body>, next to the Base UI dialogs and sheets. In Splunk the
 * loader pins #rst-copilot-root `position: fixed`, which makes the root its own
 * stacking context: sonner's z-index stays trapped inside it, and a sheet's
 * z-50 overlay at body level paints over (and blurs) every toast.
 */
const Toaster = (props: ToasterProps) => {
  const [theme, setTheme] = useState<'light' | 'dark'>(() => resolvedTheme())

  useEffect(() => {
    const sync = () => setTheme(resolvedTheme(getThemeMode()))
    window.addEventListener('rst-theme-changed', sync)
    // 'system' mode has no event of its own — the OS switch is what moves it.
    const mq = window.matchMedia('(prefers-color-scheme: dark)')
    mq.addEventListener('change', sync)
    return () => {
      window.removeEventListener('rst-theme-changed', sync)
      mq.removeEventListener('change', sync)
    }
  }, [])

  return createPortal(
    <Sonner
      theme={theme}
      className="toaster group"
      icons={{
        success: <HugeiconsIcon icon={CheckmarkCircle02Icon} strokeWidth={2} className="size-4" />,
        info: <HugeiconsIcon icon={InformationCircleIcon} strokeWidth={2} className="size-4" />,
        warning: <HugeiconsIcon icon={Alert02Icon} strokeWidth={2} className="size-4" />,
        error: <HugeiconsIcon icon={MultiplicationSignCircleIcon} strokeWidth={2} className="size-4" />,
        loading: <HugeiconsIcon icon={Loading03Icon} strokeWidth={2} className="size-4 animate-spin" />,
      }}
      style={
        {
          '--normal-bg': 'var(--popover)',
          '--normal-text': 'var(--popover-foreground)',
          '--normal-border': 'var(--border)',
          '--border-radius': 'var(--radius)',
        } as React.CSSProperties
      }
      toastOptions={{ classNames: { toast: 'cn-toast' } }}
      {...props}
    />,
    document.body,
  )
}

export { Toaster }
