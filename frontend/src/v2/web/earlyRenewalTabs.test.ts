import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { webcrypto } from 'node:crypto'
import { Controller } from './controller'
import { MultiBrowserAuthClient } from '../auth/multiClient'
import { activeMulti, readMultiMarker, writeMultiMarker } from '../auth/multiContext'
import { requestUri } from '../auth/multiProtocol'

// Two documents of one origin: real clients and controllers, one shared
// localStorage marker and one serialized origin lock, as in two browser tabs.
vi.mock('../auth/context', async original => {
  const actual = await original<typeof import('../auth/context')>()
  let tail = Promise.resolve()
  return { ...actual, locked: <T>(work: () => Promise<T>) => {
    const result = tail.then(work); tail = result.then(() => undefined, () => undefined); return result
  } }
})
const mocks = vi.hoisted(() => ({ own: vi.fn() }))
vi.mock('./protocol', async original => ({ ...await original<typeof import('./protocol')>(), ownSelf: mocks.own }))

const actor = 'ops:p1:' + 'A'.repeat(43), family = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', request = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const pair = { actorId: actor, browserSessionId: family, provider: 'privado' as const, sourceProfile: 'bank' }
let start: number
const at = (seconds: number) => start + seconds
const credential = (expiresAt: number, token = 'a.b.c') => ({ ...pair, accessToken: token, tokenType: 'Bearer', principalKind: 'human', expiresAt })
const proof = () => ({ ...pair, status: 'proof_required', principalKind: 'human', mode: 'renew', requestId: request, requestUri: requestUri(request), expiresAt: at(500) })
const holder = () => ({ status: 'candidate', requestId: request, holderDid: 'did:iden3:polygon:amoy:x3333333333', network: 'polygon:amoy', actorId: actor,
  sourceProfile: 'bank', proofDigest: 'sha256:' + 'b'.repeat(64), verifiedAt: at(255), expiresAt: at(500) })
const json = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })
function deferred() { let resolve!: (value: unknown) => void; const promise = new Promise<unknown>(r => { resolve = r }); return { promise, resolve } }
const flush = async () => { for (let i = 0; i < 30; i++) await Promise.resolve() }

let routes: Record<string, () => unknown>, tabs: Controller[] = []
beforeEach(() => {
  vi.useFakeTimers(); vi.setSystemTime(new Date('2026-12-15T12:00:00Z')); start = Math.floor(Date.now() / 1000)
  if (!AbortSignal.any) Object.defineProperty(AbortSignal, 'any', { configurable: true, value: (signals: AbortSignal[]) => {
    const c = new AbortController()
    for (const s of signals) { if (s.aborted) c.abort(); else s.addEventListener('abort', () => c.abort(), { once: true }) }
    return c.signal
  } })
  localStorage.clear(); sessionStorage.clear()
  vi.stubGlobal('crypto', webcrypto)
  vi.stubGlobal('location', { origin: 'https://ops.test', protocol: 'https:', pathname: '/admin/rbac/organizations', search: '', hash: '',
    href: 'https://ops.test/admin/rbac/organizations', replace: vi.fn(), reload: vi.fn() })
  mocks.own.mockReset().mockImplementation(async (access: { actorId: string; sourceProfile: string; expiresAt: number }) => ({ actorId: access.actorId, principalKind: 'human',
    sourceProfile: access.sourceProfile, sourceProfileDigest: 'sha256:' + 'a'.repeat(64), expiresAt: access.expiresAt,
    organizations: [{ id: '11111111-1111-4111-8111-111111111111', name: 'Bank', slug: 'bank', isOrgAdmin: true, isOrgReadonlyAdmin: false }] }))
  routes = {
    providers: () => ({ profiles: [{ id: 'bank', provider: 'privado', principalKind: 'human' }], completionPath: '/auth/complete' }),
    renew: () => credential(at(300)), preview: holder,
    logout: () => new Response(null, { status: 204, headers: { 'Cache-Control': 'no-store' } }),
  }
  vi.stubGlobal('fetch', vi.fn(async (url: string) => {
    const route = Object.keys(routes).find(name => url.endsWith('/' + name))
    if (!route) throw new Error('unexpected route ' + url)
    const value = await routes[route]()
    return value instanceof Response ? value : json(value)
  }))
})
afterEach(() => { tabs.forEach(tab => tab.stop()); tabs = []; vi.useRealTimers(); vi.unstubAllGlobals() })

async function twoTabs() {
  tabs = [new Controller(new MultiBrowserAuthClient()), new Controller(new MultiBrowserAuthClient())]
  for (const tab of tabs) await tab.start()
  for (const tab of tabs) expect(tab.snapshot().phase).toBe('selected')
  return tabs
}
// Every synchronous ownership reader in both documents: scope ownership and the
// storage event handler. A same-session renewal must not look like a change.
function expectBothSignedIn() {
  window.dispatchEvent(new StorageEvent('storage', { key: 'ops-v2.browser-context' }))
  for (const tab of tabs) {
    expect(tab.snapshot().phase).toBe('selected')
    expect(tab.ownsScope(tab.scopeRevision, actor)).toBe(true)
  }
}
async function pendingRenewal() {
  const held = deferred()
  routes.renew = () => held.promise
  await vi.advanceTimersByTimeAsync(250000); await flush() // Lead for a 300 s token: min(60, 150) - 10 = 50 s.
  expect(readMultiMarker()).toEqual(activeMulti(pair))
  expectBothSignedIn()
  held.resolve(proof()); await flush()
  await vi.advanceTimersByTimeAsync(1000); await flush()
  for (const tab of tabs) expect(tab.snapshot().renewal?.requestId).toBe(request)
  expectBothSignedIn()
}

describe('early re-verification across two tabs', () => {
  it('neither tab sees an account change while the renewal request or its confirmation is in flight', async () => {
    const [first, second] = await twoTabs()
    await pendingRenewal()
    await vi.advanceTimersByTimeAsync(1000); await flush()
    expect(first.snapshot().candidate?.requestId).toBe(request)
    const held = deferred()
    routes.complete = () => held.promise
    const confirming = first.confirm(); await flush()
    expect(readMultiMarker()).toEqual(activeMulti(pair))
    expectBothSignedIn()
    routes.renew = () => credential(at(550), 'g.h.i')
    held.resolve(credential(at(550), 'd.e.f')); await confirming
    expect(first.snapshot().self?.expiresAt).toBe(at(550))
    await vi.advanceTimersByTimeAsync(2000); await flush()
    expectBothSignedIn()
    expect(second.snapshot().renewal ?? null).toBeNull()
  })
  it('logout in the other tab during a pending early renewal still signs this tab out at once', async () => {
    const [first, second] = await twoTabs()
    await pendingRenewal()
    await second.logout()
    expect(first.ownsScope(first.scopeRevision, actor)).toBe(false)
    expect(first.snapshot().phase).toBe('context-changed'); expect(first.snapshot().self).toBeNull()
  })
  it('an account switch in the other tab during a pending early renewal still retires this tab', async () => {
    const [first] = await twoTabs()
    await pendingRenewal()
    writeMultiMarker(activeMulti({ ...pair, browserSessionId: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc' }))
    expect(first.ownsScope(first.scopeRevision, actor)).toBe(false)
    expect(first.snapshot().phase).toBe('context-changed'); expect(first.snapshot().self).toBeNull()
  })
})
