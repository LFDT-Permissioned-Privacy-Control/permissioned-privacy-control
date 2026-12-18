import { useEffect, useRef, useState } from 'react'
import type { OperationScope } from './controller'

export function useNativeTask(scope: OperationScope) {
  const [busy, setBusy] = useState(false),
    [error, setError] = useState<string | null>(null),
    live = useRef(true),
    running = useRef(false)
  useEffect(() => {
    live.current = true
    return () => {
      live.current = false
    }
  }, [])
  async function run(action: () => Promise<void>) {
    if (running.current) return
    running.current = true
    setBusy(true)
    setError(null)
    try {
      scope.check()
      await action()
      scope.check()
    } catch (e) {
      try {
        scope.check()
        if (live.current) setError(e instanceof Error ? e.message : 'The operation failed.')
      } catch {
        /* selected owner clears this view */
      }
    } finally {
      running.current = false
      if (live.current) setBusy(false)
    }
  }
  return { busy, error, run, clearError: () => setError(null) }
}
