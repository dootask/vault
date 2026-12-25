import { useEffect, useState } from 'react'

export interface AnimatedPresenceState {
  mounted: boolean
  state: 'open' | 'closed'
}

/**
 * 轻量进出场过渡 Hook：挂载后在下一帧切到 data-state="open"，关闭时先切回 "closed" 待离场动画结束后再卸载。
 */
export function useAnimatedPresence(
  open: boolean,
  exitDurationMs = 200,
): AnimatedPresenceState {
  const [mounted, setMounted] = useState(open)
  const [state, setState] = useState<'open' | 'closed'>('closed')

  useEffect(() => {
    if (open) {
      setMounted(true)
      let raf1 = 0
      let raf2 = 0
      raf1 = window.requestAnimationFrame(() => {
        raf2 = window.requestAnimationFrame(() => {
          setState('open')
        })
      })
      return () => {
        window.cancelAnimationFrame(raf1)
        window.cancelAnimationFrame(raf2)
      }
    }

    setState('closed')
    const reduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    const delay = reduced ? 0 : exitDurationMs
    const timer = window.setTimeout(() => {
      setMounted(false)
    }, delay)
    return () => window.clearTimeout(timer)
  }, [open, exitDurationMs])

  return { mounted, state }
}
