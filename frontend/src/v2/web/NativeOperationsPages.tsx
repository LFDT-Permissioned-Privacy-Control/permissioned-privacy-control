import { useEffect, useRef, useState } from 'react'
import { Controller, type OperationScope, type State } from './controller'
import { NativeCompliance } from './NativeCompliance'
import { NativeDisclosures } from './NativeDisclosures'
import { NativeDiagnostics } from './NativeDiagnostics'
import { NativeAccessLogs } from './NativeAccessLogs'

export function NativeOperationsPage({
  controller,
  state,
  section,
}: {
  controller: Controller
  state: State
  section: 'compliance' | 'disclosures' | 'logs' | 'diagnostics'
}) {
  // A renewed token for the same account re-captures the scope below without
  // remounting the page, so its filters, dialogs and results survive.
  const key = `${controller.scopeRevision}:${state.self?.actorId}:${state.self?.sourceProfileDigest}:${section}`
  return <OwnedOperations key={key} controller={controller} section={section} expires={state.self?.expiresAt} />
}
function OwnedOperations({
  controller,
  section,
  expires,
}: {
  controller: Controller
  section: 'compliance' | 'disclosures' | 'logs' | 'diagnostics'
  expires?: number
}) {
  const [owned, setOwned] = useState<{ scope: OperationScope; abort: AbortController }>(),
    [error, setError] = useState<string>()
  const current = useRef<{ scope: OperationScope; abort: AbortController }>()
  useEffect(() => {
    const abort = new AbortController()
    let delivered = false
    void controller
      .captureOperations(abort.signal)
      .then((value) => {
        value.check()
        if (abort.signal.aborted) { value.dispose(); return }
        delivered = true
        setOwned({ scope: value, abort }); setError(undefined)
      })
      .catch(() => {
        if (!abort.signal.aborted)
          setError('Cannot verify this operational session. Refresh your session and try again.')
      })
    // Cancel only a capture still in flight; a delivered scope stays live until
    // the page has moved to its successor (below) or unmounts.
    return () => { if (!delivered) abort.abort() }
  }, [controller, expires])
  // Effects run after every cleanup of the commit, and children's before this
  // one, so the page has already left the previous scope when it is retired.
  useEffect(() => {
    const previous = current.current
    current.current = owned
    if (previous && previous !== owned) { previous.abort.abort(); previous.scope.dispose() }
  }, [owned])
  useEffect(() => () => { const last = current.current; if (last) { last.abort.abort(); last.scope.dispose() } }, [])
  const scope = owned?.scope
  if (error)
    return (
      <p role="alert" className="text-error-dark">
        {error}
      </p>
    )
  if (!scope)
    return (
      <p role="status" className="py-8 text-neutral-500">
        Verifying your operational session…
      </p>
    )
  if (section === 'compliance') return <NativeCompliance scope={scope} />
  if (section === 'diagnostics') return <NativeDiagnostics scope={scope} />
  if (section === 'logs') return <NativeAccessLogs scope={scope} />
  return <NativeDisclosures scope={scope} />
}
