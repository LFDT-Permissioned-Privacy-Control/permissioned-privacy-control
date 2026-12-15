import '@testing-library/jest-dom/vitest'
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import { useEffect } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { NativeOperationsPage } from './NativeOperationsPages'
import type { Controller, OperationScope, State } from './controller'

const lifecycle = vi.hoisted(() => ({ mounts: 0, unmounts: 0 }))
function Page({ scope }: { scope: OperationScope }) {
  useEffect(() => { lifecycle.mounts++; return () => { lifecycle.unmounts++ } }, [])
  return <p data-testid="page" data-expires={scope.identity.expires}>Operations fixture</p>
}
vi.mock('./NativeCompliance', () => ({ NativeCompliance: Page }))
vi.mock('./NativeDisclosures', () => ({ NativeDisclosures: Page }))
vi.mock('./NativeDiagnostics', () => ({ NativeDiagnostics: Page }))
vi.mock('./NativeAccessLogs', () => ({ NativeAccessLogs: Page }))

const self = (expiresAt: number) => ({ actorId: 'ops:p1:' + 'A'.repeat(43), principalKind: 'human', sourceProfile: 'bank', sourceProfileDigest: 'sha256:' + 'a'.repeat(64), expiresAt, organizations: [] })
const state = (expiresAt: number): State => ({ phase: 'selected', profiles: [], self: self(expiresAt), flow: null, pending: null, candidate: null, busy: false, error: null })
afterEach(() => { cleanup(); lifecycle.mounts = lifecycle.unmounts = 0 })

describe('operations pages across a token swap', () => {
  it('re-captures the operational scope for the new token without remounting the page', async () => {
    let current = state(Math.floor(Date.now() / 1000) + 30), release = () => {}
    const disposed: number[] = [], signals: AbortSignal[] = []
    const controller = { scopeRevision: 0, captureOperations: vi.fn(async (signal: AbortSignal): Promise<OperationScope> => {
      const owner = current.self!
      if (signals.length) await new Promise<void>(done => { release = done })
      signals.push(signal)
      return { self: owner, identity: { actor: owner.actorId, expires: owner.expiresAt }, signal, check: () => {}, request: vi.fn(), dispose: () => { disposed.push(owner.expiresAt) } } as unknown as OperationScope
    }) } as unknown as Controller
    const view = render(<NativeOperationsPage controller={controller} state={current} section="compliance" />)
    const first = await screen.findByTestId('page'), before = current.self!.expiresAt
    current = state(before + 240)
    view.rerender(<NativeOperationsPage controller={controller} state={current} section="compliance" />)
    // The page keeps the old scope, still live, until the new one arrives.
    await waitFor(() => expect(controller.captureOperations).toHaveBeenCalledTimes(2))
    expect(signals[0].aborted).toBe(false); expect(disposed).toEqual([])
    expect(screen.getByTestId('page')).toHaveAttribute('data-expires', String(before))
    release()
    await waitFor(() => expect(screen.getByTestId('page')).toHaveAttribute('data-expires', String(before + 240)))
    expect(signals[0].aborted).toBe(true)
    expect(screen.getByTestId('page')).toBe(first)
    expect(lifecycle).toEqual({ mounts: 1, unmounts: 0 })
    expect(controller.captureOperations).toHaveBeenCalledTimes(2)
    expect(disposed).toEqual([before])
  })
})
