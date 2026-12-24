import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Candidate, MultiAccess, ProofRequired } from '../auth/multiProtocol'
import { MultiBrowserAuthClient } from '../auth/multiClient'
import { activeMulti, writeMultiMarker } from '../auth/multiContext'
import { deniedMulti } from '../auth/multiContext'
import { hexToString, Hex } from 'viem'
import { privateKeyToAccount } from 'viem/accounts'
import { WalletProvider } from './wallet'
import { Controller } from './controller'
import { FLOW_KEY } from './protocol'
import { AuthError, RenewalDeferred } from '../auth/protocol'
import { LocalDemoDriver } from './localDemoDriver'
import { ConfigurationViewer } from './configurationViewer'
import { fixtureEnvelope, org } from './configurationFixtures.test-support'

const mocks = vi.hoisted(() => ({ next: null as unknown, own: vi.fn(), inspect: vi.fn(), complete: vi.fn(), wallet: vi.fn(), operation: vi.fn() }))
vi.mock('../auth/multiClient', () => ({ NewMultiClient: () => mocks.next }))
vi.mock('./protocol', async original => ({ ...await original<typeof import('./protocol')>(), ownSelf: mocks.own, inspectFlow: mocks.inspect, completeFlow: mocks.complete }))
vi.mock('./walletTransport', () => ({ walletRequest: mocks.wallet }))
vi.mock('./operationsTransport', async original => ({ ...await original<typeof import('./operationsTransport')>(), operationRequest: mocks.operation }))
const a: MultiAccess = { accessToken: 'never-persist-this-token', tokenType: 'Bearer', actorId: 'ops:p1:' + 'A'.repeat(43),
  principalKind: 'human', provider: 'privado', sourceProfile: 'bank', browserSessionId: '11111111-1111-1111-1111-111111111111', expiresAt: 0 }
const b = { ...a, actorId: 'ops:p1:' + 'B'.repeat(42) + 'A', browserSessionId: '22222222-2222-2222-2222-222222222222' }
const self = (v: MultiAccess) => ({ actorId: v.actorId, principalKind: 'human', sourceProfile: v.sourceProfile, sourceProfileDigest: 'sha256:' + 'a'.repeat(64), expiresAt: v.expiresAt, organizations: [] })
function deferred<T>() { let resolve!: (v: T) => void; const promise = new Promise<T>(r => { resolve = r }); return { promise, resolve } }
function fake(v = a) {
  return { providers: vi.fn(async () => ({ profiles: [{ id: 'bank', provider: 'privado', principalKind: 'human' }], completionPath: '/auth/complete' })),
    restore: vi.fn(async () => { writeMultiMarker(activeMulti(v)); return { status: 'access', access: v } }),
    needAccess: vi.fn(async () => ({ status: 'access', access: v })),
    withAccess: vi.fn(async (_pair, fn) => ({ status: 'completed', value: await fn(v.accessToken) })),
    cancelPrivado: vi.fn(async () => undefined), previewPrivado: vi.fn(), startPrivadoLogin: vi.fn(), confirmPrivado: vi.fn(), logout: vi.fn(),
    renewDue: vi.fn((): boolean => false), renewal: vi.fn((): ProofRequired | null => null), renewalSettled: vi.fn((): boolean => false) }
}
let controller: Controller
const flush = async () => { for (let i = 0; i < 12; i++) await Promise.resolve() }
beforeEach(() => {
  vi.useFakeTimers(); vi.setSystemTime(new Date('2026-11-11T12:00:00Z'))
  // jsdom23 lacks the modern Chromium signal combinator. Keep the same abort
  // propagation in these ownership controls; the shipped API runs in Chrome.
  if (!AbortSignal.any) Object.defineProperty(AbortSignal, 'any', { configurable: true, value: (signals: AbortSignal[]) => {
    const c = new AbortController()
    for (const s of signals) { if (s.aborted) c.abort(); else s.addEventListener('abort', () => c.abort(), { once: true }) }
    return c.signal
  } })
  a.expiresAt = b.expiresAt = Math.floor(Date.now() / 1000) + 300
  localStorage.clear(); sessionStorage.clear(); history.replaceState(null, '', '/login')
  mocks.own.mockReset().mockImplementation(async v => self(v)); mocks.inspect.mockReset(); mocks.complete.mockReset()
  mocks.wallet.mockReset()
  mocks.operation.mockReset()
})
afterEach(() => { controller?.stop(); delete (window as unknown as { ethereum?: unknown }).ethereum; vi.useRealTimers(); vi.unstubAllGlobals() })
describe('document context and flow ownership', () => {
  it('accepts a first server SSO deadline within clock skew and keeps the accepted deadline', async () => {
    const id = '33333333-3333-3333-3333-333333333333'
    const flow = { id, expiresAt: a.expiresAt + 5, displayName: 'Explorer' }
    history.replaceState(null, '', '/auth/sso?flow=' + id)
    mocks.inspect.mockResolvedValueOnce(flow)
    controller = new Controller(fake() as unknown as MultiBrowserAuthClient)
    await controller.start()
    expect(controller.snapshot().flow).toEqual(flow)
    controller.stop()
    mocks.inspect.mockResolvedValueOnce({ ...flow, expiresAt: flow.expiresAt + 1 })
    controller = new Controller(fake() as unknown as MultiBrowserAuthClient)
    await controller.start()
    expect(controller.snapshot().flow).toBeNull()
  })
  it('shares one real operation scope for catalog and source when polling overlaps', async () => {
    const client = fake(), held = deferred<unknown>(), envelope = await fixtureEnvelope(), tag = '"' + 'a'.repeat(64) + '"'
    mocks.own.mockImplementation(async v => ({ ...self(v), organizations: [{ id: org, name: 'Bank', slug: 'bank', isOrgAdmin: true, isOrgReadonlyAdmin: false }] }))
    mocks.operation.mockImplementation(async (_token, endpoint: string) => {
      if (endpoint === '/api/v2/configuration/sources') return { sources: [{ id: 'current', label: 'Current' }] }
      if (endpoint === '/api/v2/method-catalog') return held.promise
      return { notModified: false, etag: tag, value: envelope }
    })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const viewer = new ConfigurationViewer(controller); viewer.setActive(true)
    const first = viewer.refresh(); await flush()
    expect(mocks.operation.mock.calls.map(call => call[1])).toContain('/api/v2/method-catalog')
    await viewer.refresh() // 2-second poll while the catalog request is still pending.
    held.resolve({ version: 'v1', methods: [{ name: 'eth_call', canonical: 'eth_call' }] }); await first
    expect(viewer.snapshot().methodCatalog.status).toBe('ready')
    expect(viewer.snapshot().project).not.toBeNull()
    expect(controller.snapshot().phase).toBe('selected')
  })

  it('owns native operation replies by the original verified session and rejects delayed or aborted delivery', async () => {
    const client = fake(), response = deferred<unknown>(), abort = new AbortController()
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const scope = await controller.captureOperations(abort.signal)
    expect(scope.self.actorId).toBe(a.actorId); expect(scope.identity.expires).toBe(a.expiresAt)
    mocks.operation.mockReturnValueOnce(response.promise)
    const reading = scope.request('/api/v1/disclosure/cases')
    writeMultiMarker(activeMulti(b)); response.resolve({ cases: ['private old value'] })
    await expect(reading).rejects.toThrow(); expect(controller.snapshot().self).toBeNull()
    scope.dispose()
    controller.stop(); mocks.next = client; writeMultiMarker(activeMulti(a)); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const cancelled = await controller.captureOperations(abort.signal); abort.abort()
    await expect(cancelled.request('/health/ready')).rejects.toThrow(); expect(mocks.operation).toHaveBeenCalledTimes(1); cancelled.dispose()
  })
  it('does not publish a warm operation scope after the original displayed proof expires', async () => {
    const client = fake(), held = deferred<ReturnType<typeof self>>()
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); mocks.own.mockReturnValueOnce(held.promise)
    const capturing = controller.captureOperations(new AbortController().signal)
    await flush(); vi.setSystemTime(new Date((a.expiresAt + 1) * 1000)); held.resolve({ ...self(a), expiresAt: a.expiresAt + 300 })
    await expect(capturing).rejects.toThrow(); expect(mocks.operation).not.toHaveBeenCalled()
  })
  it('downloads the current verified wallet credential only on an explicit action and immediately revokes its URL', async () => {
    const client = fake(), blobs: Blob[] = [], create = vi.fn((blob: Blob) => { blobs.push(blob); return 'blob:wallet-download' }), revoke = vi.fn()
    vi.stubGlobal('URL', class extends URL { static createObjectURL = create; static revokeObjectURL = revoke })
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function () {
      expect(this.download).toBe('ops-wallet-token.jwt'); expect(this.href).toBe('blob:wallet-download')
    })
    try {
      controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
      expect(create).not.toHaveBeenCalled(); await controller.downloadOwnWalletToken()
      expect(client.needAccess).toHaveBeenCalledTimes(1); expect(mocks.own).toHaveBeenCalledTimes(2)
      expect(blobs[0].type).toBe('text/plain'); expect(blobs[0].size).toBe(a.accessToken.length)
      expect(click).toHaveBeenCalledTimes(1); expect(revoke).toHaveBeenCalledWith('blob:wallet-download')
      expect(JSON.stringify(controller.snapshot())).not.toContain(a.accessToken)
      expect(JSON.stringify([...Object.values(localStorage), ...Object.values(sessionStorage)])).not.toContain(a.accessToken)
    } finally { click.mockRestore() }
  })
  it.each(['changed', 'expired', 'wrong-profile'] as const)('does not download after a held wallet token check is %s', async kind => {
    const client = fake(), held = deferred<ReturnType<typeof self>>(), create = vi.fn()
    vi.stubGlobal('URL', class extends URL { static createObjectURL = create; static revokeObjectURL = vi.fn() })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    mocks.own.mockReturnValueOnce(held.promise)
    const downloading = controller.downloadOwnWalletToken(); await flush()
    if (kind === 'changed') writeMultiMarker(activeMulti(b))
    if (kind === 'expired') vi.setSystemTime(new Date((a.expiresAt + 1) * 1000))
    held.resolve(kind === 'wrong-profile' ? { ...self(a), sourceProfile: 'another-profile' } : self(a)); await downloading
    expect(create).not.toHaveBeenCalled(); expect(controller.snapshot().busy).toBe(false)
  })
  it('copies RPC credentials only after current identity verification without adding credentials to UI state', async () => {
    const access = { ...a, accessToken: 'eyJ0eXAiOiJKV1QifQ.eyJzdWIiOiJjb3B5In0.c2ln' }, client = fake(access), writeText = vi.fn(async () => {})
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    expect(writeText).not.toHaveBeenCalled()
    expect(await controller.copyOwnRPCCredential('header')).toBe(true)
    expect(writeText).toHaveBeenLastCalledWith('Authorization: Bearer ' + access.accessToken)
    expect(await controller.copyOwnRPCCredential('foundry')).toBe(true)
    expect(writeText).toHaveBeenLastCalledWith('export ETH_RPC_HEADERS="Authorization: Bearer ' + access.accessToken + '"')
    expect(JSON.stringify(controller.snapshot())).not.toContain(access.accessToken)
    expect(JSON.stringify([...Object.values(localStorage), ...Object.values(sessionStorage)])).not.toContain(access.accessToken)
  })
  it('does not copy a delayed credential after another document switches the selected identity', async () => {
    const client = fake(), held = deferred<ReturnType<typeof self>>(), writeText = vi.fn(async () => {})
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    mocks.own.mockReturnValueOnce(held.promise)
    const copying = controller.copyOwnRPCCredential('token'); await flush()
    writeMultiMarker(activeMulti(b)); held.resolve(self(a))
    expect(await copying).toBe(false); expect(writeText).not.toHaveBeenCalled()
  })
  it('does not confirm clipboard completion after the original account is replaced', async () => {
    const client = fake(), held = deferred<void>(), writeText = vi.fn(() => held.promise)
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const copying = controller.copyOwnRPCCredential('header'); await flush()
    expect(writeText).toHaveBeenCalledTimes(1)
    writeMultiMarker(activeMulti(b)); held.resolve()
    expect(await copying).toBe(false)
  })
  it('forwards an explicit demo expected holder through the existing Privado helper only', async () => {
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required'))
    const expected = 'did:iden3:polygon:mumbai:x3333333333'
    client.startPrivadoLogin.mockResolvedValue({ requestId: '44444444-4444-4444-4444-444444444444', requestUri: location.origin + '/api/v2/auth/privado/requests/44444444-4444-4444-4444-444444444444', expiresAt: a.expiresAt, sourceProfile: 'bank', expectedActorId: null })
    mocks.next = client
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    await controller.login('bank', 'privado', expected)
    expect(client.startPrivadoLogin).toHaveBeenCalledWith('bank', expected, expect.any(Function))
    expect(client.confirmPrivado).not.toHaveBeenCalled()
  })
  it('retires an anonymous demo attempt when another tab chooses an account', async () => {
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required'))
    client.providers.mockResolvedValue({ profiles: [{ id: 'demo-privado', provider: 'privado', principalKind: 'human' }], completionPath: '/auth/complete' } as never)
    mocks.next = client; controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    let receive!: (event: MessageEvent) => void
    const popup = { closed: false, close: vi.fn(), postMessage: vi.fn() }
    const driver = new LocalDemoDriver(controller, { origin: location.origin, walletOrigin: 'https://localhost:9444', nonce: () => 'a'.repeat(64), open: () => popup, listen: fn => { receive = fn; return () => {} }, navigate: vi.fn() })
    try {
      driver.start('admin'); const originalRevision = controller.scopeRevision
      writeMultiMarker(activeMulti(b)); window.dispatchEvent(new StorageEvent('storage', { key: 'ops-v2.browser-context' })); await flush()
      expect(controller.scopeRevision).not.toBe(originalRevision)
      expect(controller.snapshot().phase).toBe('context-changed')
      receive({ origin: 'https://localhost:9444', source: popup, data: { v: 1, type: 'ready', nonce: 'a'.repeat(64), config: { v: 1, testOnly: true, opsOrigin: location.origin, network: 'polygon:mumbai', issuerDid: 'did:iden3:polygon:mumbai:x11111', verifierDid: 'did:iden3:polygon:mumbai:x22222', personas: ['admin', 'deployer', 'reader', 'outsider'].map((id, n) => ({ id, profileId: 'demo-privado', holderDid: 'did:iden3:polygon:mumbai:x' + String(n + 3).repeat(10) })) } } } as unknown as MessageEvent)
      await flush()
      expect(client.startPrivadoLogin).not.toHaveBeenCalled(); expect(client.confirmPrivado).not.toHaveBeenCalled()
      expect(localStorage.getItem('ops-v2.browser-context')).toBe(JSON.stringify(activeMulti(b)))
      expect(popup.close).toHaveBeenCalled()
    } finally { driver.dispose() }
  })
  it.each(['absent', 'empty'] as const)('presents an %s prior identity as ordinary signed out on bootstrap denial', async prior => {
    if (prior === 'empty') writeMultiMarker(deniedMulti())
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required'))
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    expect(controller.snapshot().phase).toBe('anonymous'); expect(controller.snapshot().self).toBeNull(); expect(controller.snapshot().error).toBeNull()
  })
  it.each(['fresh', 'expired'] as const)('prepares one unconfirmed QR challenge for %s ordinary entry, with no retry after cancel', async prior => {
    if (prior === 'expired') writeMultiMarker(deniedMulti(a))
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required')); mocks.next = client
    const requestId = '44444444-4444-4444-4444-444444444444'
    client.startPrivadoLogin.mockImplementation(async (_profile, _holder, current) => { current(); return { requestId, expiresAt: a.expiresAt, requestUri: location.origin + '/api/v2/auth/privado/requests/' + requestId } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    expect(controller.snapshot().ordinaryEntry).toBe(true)
    await Promise.all([controller.prepareLogin(), controller.prepareLogin()])
    expect(client.startPrivadoLogin).toHaveBeenCalledTimes(1); expect(client.startPrivadoLogin.mock.calls[0][1]).toBeUndefined()
    expect(controller.snapshot().pending?.requestId).toBe(requestId); expect(controller.snapshot().self).toBeNull()
    expect(client.confirmPrivado).not.toHaveBeenCalled(); expect(mocks.own).not.toHaveBeenCalled()
    await controller.cancel(); await controller.prepareLogin()
    expect(client.startPrivadoLogin).toHaveBeenCalledTimes(1)
  })
  it.each(['active', 'denied'] as const)('does not prepare a QR for a %s context that replaced the bootstrap owner', async phase => {
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required')); mocks.next = client
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    writeMultiMarker(phase === 'active' ? activeMulti(b) : deniedMulti(b))
    await controller.prepareLogin()
    expect(client.startPrivadoLogin).not.toHaveBeenCalled(); expect(controller.snapshot().phase).toBe('context-changed')
  })
  it('rechecks the original entry context immediately before a queued automatic challenge writes anything', async () => {
    const client = fake(), queued = deferred<void>(); client.restore.mockRejectedValue(new AuthError('login_required')); mocks.next = client
    client.startPrivadoLogin.mockImplementation(async (_profile, _holder, current) => { await queued.promise; current(); throw Error('must not reach provider') })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const preparing = controller.prepareLogin(); await flush(); writeMultiMarker(activeMulti(b)); queued.resolve(); await preparing
    expect(controller.snapshot().phase).toBe('context-changed'); expect(controller.snapshot().pending).toBeNull()
    expect(localStorage.getItem('ops-v2.browser-context')).toBe(JSON.stringify(activeMulti(b)))
  })
  it('does not guess among multiple Privado connections or replace a currently selected account', async () => {
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.prepareLogin()
    expect(client.startPrivadoLogin).not.toHaveBeenCalled(); expect(controller.snapshot().self?.actorId).toBe(a.actorId); controller.stop()
    localStorage.clear(); client.restore.mockRejectedValue(new AuthError('login_required'))
    client.providers.mockResolvedValue({ profiles: [{ id: 'bank', provider: 'privado', principalKind: 'human' }, { id: 'other', provider: 'privado', principalKind: 'human' }], completionPath: '/auth/complete' })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.prepareLogin()
    expect(client.startPrivadoLogin).not.toHaveBeenCalled()
  })
  it.each(['actor', 'pending', 'malformed', 'outage'] as const)('retains explicit feedback for %s bootstrap', async prior => {
    if (prior === 'actor') writeMultiMarker(activeMulti(a))
    if (prior === 'pending') writeMultiMarker(activeMulti(a, { kind: 'privado', mode: 'renew', sourceProfile: 'bank', requestId: '44444444-4444-4444-4444-444444444444', expiresAt: a.expiresAt, expectedActorId: a.actorId, expectedSessionId: a.browserSessionId }))
    if (prior === 'malformed') localStorage.setItem('ops-v2.browser-context', '{}')
    const client = fake(); client.restore.mockRejectedValue(new AuthError(prior === 'outage' ? 'authentication_unavailable' : 'login_required'))
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    expect(controller.snapshot().self).toBeNull(); expect(controller.snapshot().error).not.toBeNull()
  })
  it('does not hide an application inspect or callback authentication failure as normal signed out', async () => {
    history.replaceState(null, '', '/auth/sso?flow=33333333-3333-3333-3333-333333333333')
    mocks.inspect.mockRejectedValue(new AuthError('login_required'))
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required'))
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    expect(controller.snapshot().error).toBe('login_required'); controller.stop(); sessionStorage.clear()
    history.replaceState(null, '', '/auth/azure/callback')
    controller = new Controller(fake() as unknown as MultiBrowserAuthClient)
    await controller.start(Promise.resolve({ error: new AuthError('login_required') }))
    expect(controller.snapshot().error).toBe('login_required')
  })
  it('prepares a fresh SSO QR only after inspecting the original flow, without confirmation or continuation', async () => {
    const id = '33333333-3333-3333-3333-333333333333', requestId = '44444444-4444-4444-4444-444444444444'
    history.replaceState(null, '', '/auth/sso?flow=' + id)
    const flow = { id, expiresAt: a.expiresAt - 60, displayName: 'Explorer' }; mocks.inspect.mockResolvedValue(flow)
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required')); mocks.next = client
    client.startPrivadoLogin.mockImplementation(async (_profile, _holder, current) => { current(); return { requestId, expiresAt: a.expiresAt, requestUri: location.origin + '/api/v2/auth/privado/requests/' + requestId } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.prepareLogin()
    expect(client.startPrivadoLogin).toHaveBeenCalledTimes(1); expect(controller.snapshot().flow).toBe(flow)
    expect(controller.snapshot().flow?.expiresAt).toBe(a.expiresAt - 60)
    expect(client.confirmPrivado).not.toHaveBeenCalled(); expect(mocks.complete).not.toHaveBeenCalled()
  })
  it.each(['fresh', 'prior-account'] as const)('rejects a foreign denied account introduced during %s bootstrap before storage-event delivery', async prior => {
    if (prior === 'prior-account') writeMultiMarker(activeMulti(a))
    const client = fake(); client.restore.mockImplementation(async () => { writeMultiMarker(deniedMulti(b)); throw new AuthError('login_required') })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.prepareLogin()
    expect(controller.snapshot().phase).toBe('context-changed'); expect(client.startPrivadoLogin).not.toHaveBeenCalled()
  })
  it.each(['empty', 'old-account'] as const)('replaces only its own expired unsigned QR on a new %s entry, without restoring identity', async prior => {
    const requestId = '44444444-4444-4444-4444-444444444444'
    writeMultiMarker({ ...deniedMulti(prior === 'old-account' ? a : null), pendingFlow: { kind: 'privado', mode: 'login', requestId,
      sourceProfile: 'bank', expiresAt: Math.floor(Date.now() / 1000) - 1, expectedActorId: null, expectedSessionId: null } })
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required')); mocks.next = client
    client.startPrivadoLogin.mockImplementation(async (_profile, _holder, current) => { current(); return { requestId, expiresAt: a.expiresAt, requestUri: location.origin + '/api/v2/auth/privado/requests/' + requestId } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.prepareLogin()
    expect(client.startPrivadoLogin).toHaveBeenCalledTimes(1); expect(controller.snapshot().pending?.requestId).toBe(requestId)
    expect(controller.snapshot().self).toBeNull(); expect(client.confirmPrivado).not.toHaveBeenCalled()
  })
  it.each(['live', 'bound', 'renewal', 'azure'] as const)('never automatically replaces an ambiguous %s challenge', async kind => {
    const requestId = '44444444-4444-4444-4444-444444444444', expiresAt = Math.floor(Date.now() / 1000) + (kind === 'live' ? 60 : -1)
    const pending = kind === 'azure' ? { kind: 'azure' as const, sourceProfile: 'bank', stateHash: 'sha256:' + 'a'.repeat(64), expiresAt }
      : { kind: 'privado' as const, mode: kind === 'renewal' ? 'renew' as const : 'login' as const, requestId, sourceProfile: 'bank', expiresAt,
        expectedActorId: kind === 'bound' || kind === 'renewal' ? a.actorId : null, expectedSessionId: kind === 'renewal' ? a.browserSessionId : null }
    writeMultiMarker({ ...deniedMulti(a), pendingFlow: pending })
    const client = fake(); client.restore.mockRejectedValue(new AuthError('login_required')); mocks.next = client
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.prepareLogin()
    expect(client.startPrivadoLogin).not.toHaveBeenCalled(); expect(controller.snapshot().ordinaryEntry).not.toBe(true)
    expect(controller.snapshot().error).toBe('login_required')
  })
  it('resumes a still-live ordinary QR without creating another request', async () => {
    const requestId = '44444444-4444-4444-4444-444444444444'
    writeMultiMarker({ ...deniedMulti(), pendingFlow: { kind: 'privado', mode: 'login', requestId, sourceProfile: 'bank',
      expiresAt: a.expiresAt, expectedActorId: null, expectedSessionId: null } })
    const client = fake(); client.restore.mockResolvedValue({ status: 'login_in_progress', provider: 'privado', sourceProfile: 'bank',
      requestId, requestUri: location.origin + '/api/v2/auth/privado/requests/' + requestId, expiresAt: a.expiresAt } as never)
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.prepareLogin()
    expect(controller.snapshot().pending?.requestId).toBe(requestId); expect(client.startPrivadoLogin).not.toHaveBeenCalled()
  })
  it('clears an application flow that expires during awaited Continue work without waiting for a timer', async () => {
    const id = '33333333-3333-3333-3333-333333333333'
    history.replaceState(null, '', '/auth/sso?flow=' + id)
    const flow = { id, expiresAt: a.expiresAt - 100, displayName: 'Explorer' }
    mocks.inspect.mockResolvedValue(flow)
    const client = fake(), held = deferred<void>()
    client.withAccess.mockImplementation(async (_pair, fn) => { await held.promise; return { status: 'completed', value: await fn(a.accessToken) } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const finishing = controller.continue(); await flush(); vi.setSystemTime(new Date((flow.expiresAt + 1) * 1000)); held.resolve(); await finishing
    expect(controller.snapshot().phase).toBe('failed'); expect(controller.snapshot().self).toBeNull(); expect(controller.snapshot().flow).toBeNull()
    expect(controller.snapshot().busy).toBe(false); expect(controller.snapshot().error).toBe('flow_expired')
    expect(mocks.complete).not.toHaveBeenCalled(); expect(sessionStorage.getItem(FLOW_KEY)).toBeNull()
  })
  it.each(['/account', '/admin', '/admin/account', '/admin/rbac', '/admin/rbac/organizations', '/admin/rbac/groups?org=11111111-1111-1111-1111-111111111111'])(
    'restores on the exact native Admin entry %s without resuming a saved application', async path => {
      history.replaceState(null, '', path)
      sessionStorage.setItem(FLOW_KEY, JSON.stringify({ version: 1, phase: 'pending', id: '33333333-3333-3333-3333-333333333333', expiresAt: a.expiresAt }))
      const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient)
      await controller.start()
      expect(controller.snapshot().phase).toBe('selected'); expect(controller.snapshot().flow).toBeNull()
      expect(client.restore).toHaveBeenCalledTimes(1); expect(sessionStorage.getItem(FLOW_KEY)).toBeNull()
      expect(mocks.inspect).not.toHaveBeenCalled(); expect(mocks.complete).not.toHaveBeenCalled()
    })
  it.each(['/admin/rbac?%6frg=11111111-1111-1111-1111-111111111111', '/admin/rbac?', '/admin/rbac?return=/admin', '/admin/users', '/admin/account#private'])(
    'denies malformed Admin entry %s before restoring any account', async path => {
      history.replaceState(null, '', path)
      const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
      expect(controller.snapshot().phase).toBe('failed'); expect(controller.snapshot().self).toBeNull()
      expect(client.restore).not.toHaveBeenCalled(); expect(mocks.own).not.toHaveBeenCalled()
    })
  it.each(['/account', '/admin/rbac/groups?org=11111111-1111-1111-1111-111111111111'])('retains selected context across Back/Forward to %s and retires wallet work', async path => {
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const retire = vi.spyOn(controller.wallet, 'cancel'), scope = controller.scopeRevision
    history.pushState(null, '', path)
    window.dispatchEvent(new PopStateEvent('popstate'))
    expect(controller.snapshot().self?.actorId).toBe(a.actorId); expect(controller.scopeRevision).toBe(scope)
    expect(retire).toHaveBeenCalledTimes(1); expect(client.restore).toHaveBeenCalledTimes(1)
  })
  it.each(['expired', 'changed', 'malformed'] as const)('does not retain private self on %s navigation', async kind => {
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    if (kind === 'expired') vi.setSystemTime(new Date((a.expiresAt + 1) * 1000))
    if (kind === 'changed') writeMultiMarker(activeMulti(b))
    history.pushState(null, '', kind === 'malformed' ? '/admin/rbac?unknown=1' : '/admin/account')
    window.dispatchEvent(new PopStateEvent('popstate'))
    expect(controller.snapshot().phase).toBe('failed'); expect(controller.snapshot().self).toBeNull()
  })
  it('does not retain an in-progress proof or SSO flow as ordinary Admin navigation', async () => {
    const client = fake(); mocks.next = client
    client.startPrivadoLogin.mockResolvedValue({ requestId: '44444444-4444-4444-4444-444444444444',
      requestUri: location.origin + '/api/v2/auth/privado/requests/44444444-4444-4444-4444-444444444444', expiresAt: a.expiresAt })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.login('bank', 'privado')
    history.pushState(null, '', '/admin/account'); window.dispatchEvent(new PopStateEvent('popstate'))
    expect(controller.snapshot().pending).toBeNull(); expect(controller.snapshot().self).toBeNull(); controller.stop()
    history.replaceState(null, '', '/auth/sso?flow=33333333-3333-3333-3333-333333333333')
    mocks.inspect.mockResolvedValue({ id: '33333333-3333-3333-3333-333333333333', expiresAt: a.expiresAt, displayName: 'Explorer' })
    controller = new Controller(fake() as unknown as MultiBrowserAuthClient); await controller.start()
    history.pushState(null, '', '/admin/account'); window.dispatchEvent(new PopStateEvent('popstate'))
    expect(controller.snapshot().self).toBeNull(); expect(controller.snapshot().phase).toBe('failed')
    expect(mocks.complete).not.toHaveBeenCalled()
  })
  it('fences local source reads against a shared marker change before its storage event arrives', async () => {
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const revision = controller.scopeRevision
    expect(controller.ownsScope(revision, a.actorId)).toBe(true)
    writeMultiMarker(activeMulti(b))
    expect(controller.ownsScope(revision, a.actorId)).toBe(false)
    expect(controller.snapshot().self).toBeNull(); expect(controller.snapshot().phase).toBe('context-changed')
  })
  it('retires the confidential UI scope on expiry even when the same account renews immediately afterwards', async () => {
    const client = fake(), renewal = deferred<{ status: 'access'; access: MultiAccess }>()
    client.needAccess.mockReturnValue(renewal.promise)
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const revision = controller.scopeRevision
    vi.setSystemTime(new Date((a.expiresAt + 1) * 1000)); await vi.advanceTimersByTimeAsync(1000)
    expect(controller.snapshot().self).toBeNull(); expect(controller.scopeRevision).toBeGreaterThan(revision)
    renewal.resolve({ status: 'access', access: { ...a, expiresAt: Math.floor(Date.now() / 1000) + 300 } }); await flush()
    expect(controller.snapshot().self?.actorId).toBe(a.actorId)
    expect(controller.ownsScope(revision, a.actorId)).toBe(false)
  })
  it('restores once and requires explicit acceptance of an external account change', async () => {
    const first = fake(); mocks.next = first; controller = new Controller(first as unknown as MultiBrowserAuthClient)
    await controller.start(); await controller.start(); expect(first.restore).toHaveBeenCalledTimes(1)
    expect(controller.snapshot().self?.actorId).toBe(a.actorId)
    writeMultiMarker(activeMulti(b)); window.dispatchEvent(new StorageEvent('storage', { key: 'ops-v2.browser-context' }))
    expect(controller.snapshot().phase).toBe('context-changed'); expect(controller.snapshot().self).toBeNull()
    await vi.advanceTimersByTimeAsync(4000); expect(first.restore).toHaveBeenCalledTimes(1)
    mocks.next = fake(b); await controller.useCurrent()
    expect(controller.snapshot().self?.actorId).toBe(b.actorId)
    expect(JSON.stringify([...Object.values(localStorage), ...Object.values(sessionStorage)])).not.toContain(a.accessToken)
  })
  it('cannot publish old own-self when another account wins during its HTTP request', async () => {
    const waiting = deferred<ReturnType<typeof self>>(); mocks.own.mockReturnValueOnce(waiting.promise)
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient)
    const started = controller.start(); await flush(); expect(mocks.own).toHaveBeenCalledTimes(1)
    writeMultiMarker(activeMulti(b)); waiting.resolve(self(a)); await started
    expect(controller.snapshot().phase).toBe('context-changed'); expect(controller.snapshot().self).toBeNull()
  })
  it('fences the actual complete POST after an awaited helper renewal and never replays an uncertain completion', async () => {
    history.replaceState(null, '', '/auth/sso?flow=33333333-3333-3333-3333-333333333333')
    const flow = { id: '33333333-3333-3333-3333-333333333333', expiresAt: a.expiresAt, displayName: 'Explorer' }
    mocks.inspect.mockResolvedValue(flow)
    const client = fake(); const held = deferred<void>()
    client.withAccess.mockImplementation(async (_pair, fn) => { await held.promise; return { status: 'completed', value: await fn(a.accessToken) } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const finishing = controller.continue(); await flush()
    writeMultiMarker(activeMulti(b)); window.dispatchEvent(new StorageEvent('storage', { key: 'ops-v2.browser-context' }))
    held.resolve(); await finishing; expect(mocks.complete).not.toHaveBeenCalled(); expect(controller.snapshot().phase).toBe('context-changed')
    mocks.next = fake(a); writeMultiMarker(activeMulti(a)); await controller.useCurrent()
    mocks.complete.mockRejectedValue(new Error('unknown response'))
    await controller.continue(); await controller.continue()
    expect(mocks.complete).toHaveBeenCalledTimes(1); expect(controller.snapshot().flow).toBeNull(); expect(sessionStorage.getItem(FLOW_KEY)).toBeNull()
  })
  it('discards an old inspect after navigation and cannot extend saved original expiry', async () => {
    const id = '33333333-3333-3333-3333-333333333333'
    history.replaceState(null, '', '/auth/sso?flow=' + id)
    const waiting = deferred<unknown>(); mocks.inspect.mockReturnValueOnce(waiting.promise)
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient)
    const started = controller.start(); await flush(); window.dispatchEvent(new PopStateEvent('popstate'))
    waiting.resolve({ id, displayName: 'Late app', expiresAt: a.expiresAt }); await started
    expect(controller.snapshot().flow).toBeNull(); expect(client.restore).not.toHaveBeenCalled()
    controller.stop()
    sessionStorage.setItem(FLOW_KEY, JSON.stringify({ version: 1, phase: 'pending', id, expiresAt: a.expiresAt - 100 }))
    mocks.inspect.mockResolvedValue({ id, displayName: 'App', expiresAt: a.expiresAt })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    expect(controller.snapshot().phase).toBe('failed'); expect(controller.snapshot().flow).toBeNull()
  })
  it('clears expired display facts and uses genuine proof renewal instead of extending them', async () => {
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    client.needAccess.mockResolvedValue({ status: 'proof_required', ...a, mode: 'renew', requestId: '44444444-4444-4444-4444-444444444444', requestUri: location.origin + '/api/v2/auth/privado/requests/44444444-4444-4444-4444-444444444444' } as never)
    await vi.advanceTimersByTimeAsync(295000)
    expect(client.needAccess).toHaveBeenCalledTimes(1); expect(controller.snapshot().self).toBeNull(); expect(controller.snapshot().phase).toBe('proof-pending')
  })
  it('the real expiry controller triggers a fresh proof in an already-owned demo wallet', async () => {
    const client = fake(), id = '44444444-4444-4444-4444-444444444444'
    const pending = { status: 'proof_required' as const, ...a, mode: 'renew' as const, requestId: id,
      requestUri: location.origin + '/api/v2/auth/privado/requests/' + id, expiresAt: a.expiresAt + 300 }
    client.needAccess.mockImplementation(async () => {
      writeMultiMarker({ ...deniedMulti(a), pendingFlow: { kind: 'privado', mode: 'renew', requestId: id, sourceProfile: a.sourceProfile, expiresAt: pending.expiresAt, expectedActorId: a.actorId, expectedSessionId: a.browserSessionId } })
      return pending as never
    })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const popup = { closed: false, close: vi.fn(), postMessage: vi.fn() }
    const driver = new LocalDemoDriver(controller, { origin: location.origin, walletOrigin: 'https://localhost:9444', nonce: () => 'a'.repeat(64), open: () => popup, listen: () => () => {}, navigate: vi.fn(), autoRenew: true })
    // Seed only the successfully established window; the expiry timer, refresh,
    // pending challenge and ownership checks below all run in real controller code.
    Object.assign(driver, { demoSession: { persona: 'admin', nonce: 'a'.repeat(64), popup,
      identity: { id: 'admin', profileId: a.sourceProfile, holderDid: 'did:iden3:polygon:mumbai:x3333333333' },
      config: { network: 'polygon:mumbai' }, actor: a.actorId, session: a.browserSessionId,
      profileDigest: self(a).sourceProfileDigest, until: Date.now() + 1800000 } })
    try {
      await vi.advanceTimersByTimeAsync(295000); await flush()
      expect(client.needAccess).toHaveBeenCalledTimes(1)
      expect(controller.snapshot().phase).toBe('proof-pending')
      expect(popup.postMessage).toHaveBeenCalledWith({ v: 1, type: 'prove', nonce: 'a'.repeat(64), persona: 'admin', requestUri: pending.requestUri }, 'https://localhost:9444')
    } finally { driver.dispose() }
  })
  it('stops an expired proof and discards its delayed candidate after explicit cancellation', async () => {
    const client = fake(); mocks.next = client
    client.startPrivadoLogin.mockResolvedValue({ requestId: '44444444-4444-4444-4444-444444444444',
      requestUri: location.origin + '/api/v2/auth/privado/requests/44444444-4444-4444-4444-444444444444', expiresAt: Math.floor(Date.now() / 1000) + 3 })
    const pending = deferred<unknown>(); client.previewPrivado.mockReturnValue(pending.promise)
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await controller.login('bank', 'privado')
    await vi.advanceTimersByTimeAsync(1000); expect(client.previewPrivado).toHaveBeenCalledTimes(1)
    await controller.cancel(); pending.resolve({ status: 'candidate', requestId: '44444444-4444-4444-4444-444444444444', holderDid: 'late' }); await flush()
    expect(controller.snapshot().candidate).toBeNull(); expect(controller.snapshot().phase).toBe('anonymous')
    await controller.login('bank', 'privado'); await vi.advanceTimersByTimeAsync(3000)
    expect(controller.snapshot().pending).toBeNull(); expect(controller.snapshot().candidate).toBeNull(); expect(controller.snapshot().phase).toBe('anonymous')
  })
  it('finishes its shared-marker cancellation before accepting another demo gesture', async () => {
    const client = fake(), held = deferred<void>()
    client.restore.mockRejectedValue(new AuthError('login_required'))
    client.providers.mockResolvedValue({ profiles: [{ id: 'demo-privado', provider: 'privado', principalKind: 'human' }], completionPath: '/auth/complete' } as never)
    const requestId = '44444444-4444-4444-4444-444444444444'
    client.startPrivadoLogin.mockResolvedValue({ requestId, requestUri: location.origin + '/api/v2/auth/privado/requests/' + requestId, expiresAt: a.expiresAt, sourceProfile: 'demo-privado', expectedActorId: null })
    client.cancelPrivado.mockImplementation(async () => { await held.promise; writeMultiMarker(deniedMulti()) })
    mocks.next = client; controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    await controller.login('demo-privado', 'privado')
    const cancelling = controller.cancel()
    expect(controller.snapshot().pending).toBeNull(); expect(controller.snapshot().busy).toBe(true)
    let receive!: (event: MessageEvent) => void
    const popup = { closed: false, close: vi.fn(), postMessage: vi.fn() }, open = vi.fn(() => popup)
    const driver = new LocalDemoDriver(controller, { origin: location.origin, walletOrigin: 'https://localhost:9444', nonce: () => 'a'.repeat(64), open, listen: fn => { receive = fn; return () => {} }, navigate: vi.fn() })
    try {
      driver.start('reader'); expect(open).not.toHaveBeenCalled()
      held.resolve(); await cancelling
      expect(controller.snapshot().busy).toBe(false)
      driver.start('reader'); expect(open).toHaveBeenCalledTimes(1)
      receive({ origin: 'https://localhost:9444', source: popup, data: { v: 1, type: 'ready', nonce: 'a'.repeat(64), config: { v: 1, testOnly: true, opsOrigin: location.origin, network: 'polygon:mumbai', issuerDid: 'did:iden3:polygon:mumbai:x11111', verifierDid: 'did:iden3:polygon:mumbai:x22222', personas: ['admin', 'deployer', 'reader', 'outsider'].map((id, n) => ({ id, profileId: 'demo-privado', holderDid: 'did:iden3:polygon:mumbai:x' + String(n + 3).repeat(10) })) } } } as unknown as MessageEvent)
      await flush()
      expect(client.startPrivadoLogin).toHaveBeenCalledTimes(2)
      expect(popup.postMessage).toHaveBeenCalledTimes(1)
      expect(driver.snapshot().error).toBeNull()
    } finally { driver.dispose() }
  })
  it('retires only the original completion while a new account completion is pending', async () => {
    history.replaceState(null, '', '/auth/sso?flow=33333333-3333-3333-3333-333333333333')
    const flow = { id: '33333333-3333-3333-3333-333333333333', expiresAt: a.expiresAt, displayName: 'Explorer' }
    mocks.inspect.mockResolvedValue(flow)
    const oldClient = fake(), oldHeld = deferred<void>(), newHeld = deferred<void>()
    oldClient.withAccess.mockImplementation(async (_pair, fn) => { await oldHeld.promise; return { status: 'completed', value: await fn(a.accessToken) } })
    controller = new Controller(oldClient as unknown as MultiBrowserAuthClient); await controller.start()
    const oldCompletion = controller.continue(); await flush()
    writeMultiMarker(activeMulti(b)); window.dispatchEvent(new StorageEvent('storage', { key: 'ops-v2.browser-context' }))
    const newClient = fake(b)
    newClient.withAccess.mockImplementation(async (_pair, fn) => { await newHeld.promise; return { status: 'completed', value: await fn(b.accessToken) } })
    mocks.next = newClient; await controller.useCurrent()
    const newCompletion = controller.continue(); await flush()
    try {
      oldHeld.resolve(); await oldCompletion
      expect(controller.snapshot().flow?.id).toBe(flow.id); expect(controller.snapshot().busy).toBe(true)
      expect(sessionStorage.getItem(FLOW_KEY)).not.toBeNull(); expect(mocks.complete).not.toHaveBeenCalled()
    } finally { controller.stop(); newHeld.resolve(); await newCompletion }
  })
  it('clears private facts on pagehide and reloads a persisted return instead of reviving stopped state', async () => {
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    expect(controller.snapshot().self?.actorId).toBe(a.actorId)
    const reload = vi.fn(); vi.stubGlobal('location', { reload })
    window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }))
    expect(controller.snapshot().self).toBeNull(); expect(controller.snapshot().candidate).toBeNull()
    await vi.advanceTimersByTimeAsync(301000)
    window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })); await flush()
    expect(controller.snapshot().self).toBeNull(); expect(reload).toHaveBeenCalledTimes(1)
    await controller.useCurrent(); expect(controller.snapshot().self).toBeNull()
  })
})

const walletSigner = privateKeyToAccount(('0x' + '17'.repeat(32)) as Hex)
const walletAddress = walletSigner.address.toLowerCase()
const walletUTC = (at: number) => new Date(at * 1000).toISOString().replace('.000Z', 'Z')
function walletProof() {
  const nonce = 'ab'.repeat(32), issued = Math.floor(Date.now() / 1000), expiresAt = walletUTC(issued + 300)
  return { nonce, expiresAt, message: ['OPS wallet link v1', 'Service: https://wallet-source.test', 'Network: sha256:' + 'a'.repeat(64), 'Actor: ' + a.actorId, 'Address: ' + walletAddress, 'Nonce: ' + nonce, 'IssuedAt: ' + walletUTC(issued), 'ExpiresAt: ' + expiresAt, '', 'I authorize this wallet to be linked to this OPS identity. This does not authorize a transaction.'].join('\n') }
}
function installWallet(sign?: (message: string) => Promise<string>) {
  let linked = false
  const request = vi.fn(async ({ method, params }: { method: string; params?: unknown[] }) => {
    if (method === 'eth_accounts' || method === 'eth_requestAccounts') return [walletAddress]
    if (method === 'personal_sign') {
      expect(params?.[1]).toBe(walletAddress)
      const message = hexToString(params?.[0] as Hex)
      expect(message).toBe(walletProof().message)
      return sign ? sign(message) : walletSigner.signMessage({ message })
    }
    throw Error('unexpected wallet provider method')
  })
  const provider: WalletProvider = { request }
  Object.defineProperty(window, 'ethereum', { configurable: true, value: provider })
  mocks.wallet.mockImplementation(async (_token, path, _options, _signal, check) => {
    check()
    if (path === '/eth/link/challenge') return walletProof()
    if (path === '/eth/link/verify') { linked = true; return { address: walletAddress, status: 'linked' } }
    if (path === '/eth/addresses/' + walletAddress) { linked = false; return { address: walletAddress, status: 'revoked' } }
    if (path === '/eth/addresses') return linked ? [{ address: walletAddress, verifiedAt: walletUTC(Math.floor(Date.now() / 1000)), proofVersion: 2 }] : []
    throw Error('unexpected wallet path')
  })
  return request
}
async function openWallet() { await controller.wallet.connect(); await controller.wallet.select(walletAddress) }

describe('central immutable wallet operation and renewal boundary', () => {
  it('cancels an initial wallet-accounts prompt before its delayed result can create a challenge', async () => {
    const request = installWallet(), held = deferred<string[]>(), original = request.getMockImplementation()!
    request.mockImplementation(async args => args.method === 'eth_requestAccounts' ? held.promise : original(args))
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const connecting = controller.wallet.connect(); await flush()
    expect(request).toHaveBeenCalledWith({ method: 'eth_requestAccounts' })
    expect(controller.wallet.snapshot()).toMatchObject({ task: 'linking', stage: 'idle', busy: true, submitting: false })
    controller.wallet.cancel(); held.resolve([walletAddress]); await connecting
    expect(controller.wallet.snapshot()).toMatchObject({ task: null, stage: 'idle', busy: false, accounts: [] })
    expect(mocks.wallet).not.toHaveBeenCalled()
  })
  it('marks the write as submitted before awaiting verify and clears that display flag on owned result', async () => {
    installWallet()
    const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await openWallet(); await controller.wallet.sign()
    const original = mocks.wallet.getMockImplementation()!, held = deferred<unknown>()
    mocks.wallet.mockImplementation(async (...args) => args[1] === '/eth/link/verify' ? held.promise : original(...args))
    const writing = controller.wallet.confirm(); await flush()
    expect(controller.wallet.snapshot()).toMatchObject({ task: 'linking', submitting: true, busy: true })
    held.resolve({ address: walletAddress, status: 'linked' }); await writing
    expect(controller.wallet.snapshot()).toMatchObject({ task: null, submitting: false, busy: false, loaded: true })
  })
  it('warms up exactly once with actual Self, then keeps one token across challenge/confirm/own', async () => {
    installWallet()
    const access = { ...a, accessToken: 'new-original-token' }, client = fake()
    client.needAccess.mockImplementation(async () => { writeMultiMarker(deniedMulti(a)); writeMultiMarker(activeMulti(a)); return { status: 'access', access } })
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    await openWallet(); expect(client.needAccess).toHaveBeenCalledTimes(1); expect(mocks.own).toHaveBeenCalledTimes(2)
    access.accessToken = 'a-later-mutated-helper-value'
    await controller.wallet.sign(); expect(controller.wallet.snapshot().stage).toBe('confirm')
    await controller.wallet.confirm()
    expect(mocks.wallet.mock.calls.map(c => c[1])).toEqual(['/eth/link/challenge', '/eth/link/verify', '/eth/addresses'])
    expect(mocks.wallet.mock.calls.every(c => c[0] === 'new-original-token')).toBe(true)
    expect(client.needAccess).toHaveBeenCalledTimes(1)
    expect(controller.wallet.snapshot().links[0].address).toBe(walletAddress)
  })
  it('queued same-pair require-login and active events retire held prompt even when final bytes are original', async () => {
    const held = deferred<string>(), request = installWallet(() => held.promise), client = fake()
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await openWallet()
    const pending = controller.wallet.sign(); await flush()
    expect(request).toHaveBeenCalledWith(expect.objectContaining({ method: 'personal_sign' }))
    const original = localStorage.getItem('ops-v2.browser-context')
    writeMultiMarker(deniedMulti(a)); writeMultiMarker(activeMulti(a))
    expect(localStorage.getItem('ops-v2.browser-context')).toBe(original)
    window.dispatchEvent(new StorageEvent('storage', { key: 'ops-v2.browser-context', newValue: original }))
    expect(controller.wallet.snapshot().message).toBeNull(); expect(controller.snapshot().self?.actorId).toBe(a.actorId)
    held.resolve(await walletSigner.signMessage({ message: walletProof().message })); await pending; await controller.wallet.confirm()
    expect(mocks.wallet.mock.calls.map(c => c[1])).toEqual(['/eth/link/challenge'])
  })
  it('local refresh retires a prompt BEFORE awaiting same-pair helper renewal', async () => {
    const heldSign = deferred<string>(), heldRenew = deferred<{ status: 'access'; access: MultiAccess }>(), client = fake()
    installWallet(() => heldSign.promise); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await openWallet()
    const signing = controller.wallet.sign(); await flush(); client.needAccess.mockReturnValueOnce(heldRenew.promise)
    const refreshing = controller.refresh()
    expect(controller.wallet.snapshot().message).toBeNull(); expect(controller.wallet.snapshot().busy).toBe(false)
    heldRenew.resolve({ status: 'access', access: a }); await refreshing
    heldSign.resolve(await walletSigner.signMessage({ message: walletProof().message })); await signing; await controller.wallet.confirm()
    expect(mocks.wallet.mock.calls.map(c => c[1])).toEqual(['/eth/link/challenge'])
  })
  it('pending Privado warm-up stops the wallet action before provider calls or nonce creation', async () => {
    const request = installWallet(), client = fake()
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    client.needAccess.mockResolvedValueOnce({ status: 'proof_required', ...a, mode: 'renew', requestId: '44444444-4444-4444-4444-444444444444', requestUri: location.origin + '/api/v2/auth/privado/requests/44444444-4444-4444-4444-444444444444' } as never)
    await controller.wallet.connect()
    expect(controller.snapshot().phase).toBe('proof-pending'); expect(request).not.toHaveBeenCalled(); expect(mocks.wallet).not.toHaveBeenCalled(); expect(mocks.own).toHaveBeenCalledTimes(1)
    expect(controller.wallet.snapshot().busy).toBe(false)
  })
  it('stale warm-up cannot revive a canceled prompt or erase newer wallet work', async () => {
    installWallet(); const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const held = deferred<ReturnType<typeof self>>(); mocks.own.mockReturnValueOnce(held.promise)
    const old = controller.wallet.connect(); await flush(); await controller.wallet.load()
    const current = controller.wallet.snapshot(); held.resolve(self(a)); await old
    expect(controller.wallet.snapshot()).toBe(current); expect(current.stage).toBe('idle'); expect(current.busy).toBe(false)
    expect(mocks.wallet.mock.calls.map(c => c[1])).toEqual(['/eth/addresses'])
  })
  it('an unavailable warm-up leaves no stuck busy state and does not request a signature', async () => {
    const request = installWallet(), client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    client.needAccess.mockRejectedValueOnce(new Error('bounded fixture unavailable'))
    await controller.wallet.connect(); expect(controller.wallet.snapshot().busy).toBe(false); expect(controller.wallet.snapshot().error).toBeTruthy(); expect(request).not.toHaveBeenCalled()
  })
  it('unknown verify output cannot replay the action; explicit refreshed own lookup reconciles it', async () => {
    installWallet(); const client = fake(); controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start(); await openWallet(); await controller.wallet.sign()
    const original = mocks.wallet.getMockImplementation()!
    mocks.wallet.mockImplementationOnce(async (...args) => { await original(...args); throw Error('owned withheld reply') })
    await controller.wallet.confirm(); await controller.wallet.confirm()
    expect(mocks.wallet.mock.calls.map(c => c[1])).toEqual(['/eth/link/challenge', '/eth/link/verify'])
    await controller.wallet.load(); expect(mocks.wallet.mock.calls.map(c => c[1])).toEqual(['/eth/link/challenge', '/eth/link/verify', '/eth/addresses'])
    expect(controller.wallet.snapshot().links[0].address).toBe(walletAddress)
  })
})

describe('early re-verification keeps the console', () => {
  const id = '55555555-5555-4555-8555-555555555555'
  const request = (): ProofRequired => ({ status: 'proof_required', ...a, provider: 'privado', principalKind: 'human', mode: 'renew', requestId: id,
    requestUri: location.origin + '/api/v2/auth/privado/requests/' + id, expiresAt: a.expiresAt + 240 })
  const holder = (): Candidate => ({ status: 'candidate', requestId: id, holderDid: 'did:iden3:polygon:amoy:x3333333333', network: 'polygon:amoy',
    actorId: a.actorId, sourceProfile: a.sourceProfile, proofDigest: 'sha256:' + 'b'.repeat(64), verifiedAt: Math.floor(Date.now() / 1000), expiresAt: a.expiresAt + 240 })
  // A client whose final-minute renewal keeps the current token and leaves a
  // same-session fresh-proof request in the shared context.
  function earlyClient() {
    const client = fake()
    let pending: ProofRequired | null = null
    client.renewDue.mockImplementation(() => !pending && Date.now() / 1000 >= a.expiresAt - 60)
    client.needAccess.mockImplementation(async () => {
      if (!pending && Date.now() / 1000 >= a.expiresAt - 60) pending = request()
      return { status: 'access', access: a }
    })
    client.renewal.mockImplementation(() => pending)
    client.previewPrivado.mockResolvedValue({ status: 'waiting', requestId: id, sourceProfile: a.sourceProfile, expiresAt: a.expiresAt + 240 })
    return { client, settle: () => { pending = null } }
  }
  async function renewing() {
    const { client, settle } = earlyClient()
    history.replaceState(null, '', '/admin/rbac/organizations')
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const revision = controller.scopeRevision, self = controller.snapshot().self
    await vi.advanceTimersByTimeAsync(238000); await flush()
    expect(client.needAccess).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(3000); await flush()
    return { client, settle, revision, self }
  }
  it('starts a renewal in the final minute and keeps the same signed-in scope while the proof is pending', async () => {
    const { client, revision, self } = await renewing()
    const state = controller.snapshot()
    expect(client.needAccess).toHaveBeenCalledTimes(1)
    expect(state.phase).toBe('selected'); expect(state.self).toBe(self); expect(state.pending).toBeNull()
    expect(state.renewal?.requestId).toBe(id)
    expect(controller.scopeRevision).toBe(revision); expect(controller.ownsScope(revision, a.actorId)).toBe(true)
    await vi.advanceTimersByTimeAsync(1000); await flush()
    expect(client.previewPrivado).toHaveBeenCalledWith(id)
    expect(client.needAccess).toHaveBeenCalledTimes(1) // No second renewal while the proof is pending.
  })
  it('swaps the token after the fresh proof without changing the console scope', async () => {
    const { client, revision } = await renewing()
    client.previewPrivado.mockResolvedValue(holder())
    await vi.advanceTimersByTimeAsync(1000); await flush()
    expect(controller.snapshot().candidate?.requestId).toBe(id)
    const next = { ...a, expiresAt: a.expiresAt + 240 }
    client.confirmPrivado.mockResolvedValue(next); client.renewal.mockReturnValue(null)
    await controller.confirm()
    const state = controller.snapshot()
    expect(state.phase).toBe('selected'); expect(state.self?.expiresAt).toBe(next.expiresAt); expect(state.renewal).toBeNull()
    expect(controller.scopeRevision).toBe(revision); expect(controller.ownsScope(revision, a.actorId)).toBe(true)
  })
  it('falls back to the ordinary fresh-proof screen at the real expiry', async () => {
    const { client, revision } = await renewing()
    client.needAccess.mockResolvedValue(request() as never)
    vi.setSystemTime(new Date(a.expiresAt * 1000)); await vi.advanceTimersByTimeAsync(1000); await flush()
    const state = controller.snapshot()
    expect(state.self).toBeNull(); expect(state.renewal).toBeNull(); expect(state.phase).toBe('proof-pending')
    expect(controller.scopeRevision).toBeGreaterThan(revision); expect(controller.ownsScope(revision, a.actorId)).toBe(false)
  })
  it('keeps the session when another tab already confirmed the proof', async () => {
    const { client, settle } = await renewing()
    client.previewPrivado.mockResolvedValue(holder())
    await vi.advanceTimersByTimeAsync(1000); await flush()
    settle(); client.renewalSettled.mockReturnValue(true); client.confirmPrivado.mockRejectedValue(new AuthError('login_required'))
    await controller.confirm()
    const state = controller.snapshot()
    expect(state.phase).toBe('selected'); expect(state.self?.actorId).toBe(a.actorId); expect(state.renewal).toBeNull(); expect(state.busy).toBe(false)
  })
  it('fails closed when the fresh proof cannot be confirmed', async () => {
    const { client } = await renewing()
    client.previewPrivado.mockResolvedValue(holder())
    await vi.advanceTimersByTimeAsync(1000); await flush()
    client.confirmPrivado.mockRejectedValue(new AuthError('authentication_unavailable'))
    await controller.confirm()
    const state = controller.snapshot()
    expect(state.self).toBeNull(); expect(state.renewal).toBeNull(); expect(state.phase).toBe('failed')
  })
  it('lets an already-owned demo wallet prove early without leaving the console', async () => {
    const { client } = earlyClient()
    history.replaceState(null, '', '/admin/rbac/organizations')
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    const popup = { closed: false, close: vi.fn(), postMessage: vi.fn() }
    writeMultiMarker(activeMulti(a, { kind: 'privado', mode: 'renew', requestId: id, sourceProfile: a.sourceProfile, expiresAt: a.expiresAt + 240, expectedActorId: a.actorId, expectedSessionId: a.browserSessionId }))
    const driver = new LocalDemoDriver(controller, { origin: location.origin, walletOrigin: 'https://localhost:9444', nonce: () => 'a'.repeat(64), open: () => popup, listen: () => () => {}, navigate: vi.fn(), autoRenew: true })
    Object.assign(driver, { demoSession: { persona: 'admin', nonce: 'a'.repeat(64), popup,
      identity: { id: 'admin', profileId: a.sourceProfile, holderDid: 'did:iden3:polygon:mumbai:x3333333333' },
      config: { network: 'polygon:mumbai' }, actor: a.actorId, session: a.browserSessionId,
      profileDigest: self(a).sourceProfileDigest, until: Date.now() + 1800000 } })
    try {
      await vi.advanceTimersByTimeAsync(241000); await flush()
      expect(controller.snapshot().phase).toBe('selected'); expect(controller.snapshot().renewal?.requestId).toBe(id)
      expect(popup.postMessage).toHaveBeenCalledWith({ v: 1, type: 'prove', nonce: 'a'.repeat(64), persona: 'admin', requestUri: request().requestUri }, 'https://localhost:9444')
    } finally { driver.dispose() }
  })
  it('confirms early without busy state, so the configuration view keeps its owner', async () => {
    mocks.own.mockImplementation(async v => ({ ...self(v), organizations: [{ id: org, name: 'Bank', slug: 'bank', isOrgAdmin: true, isOrgReadonlyAdmin: false }] }))
    const { client } = await renewing()
    const viewer = new ConfigurationViewer(controller); viewer.observe()
    const observation = viewer.snapshot().observation, busy: boolean[] = []
    const stop = controller.subscribe(() => { busy.push(controller.snapshot().busy); viewer.observe() })
    client.previewPrivado.mockResolvedValue(holder())
    await vi.advanceTimersByTimeAsync(1000); await flush()
    client.confirmPrivado.mockResolvedValue({ ...a, expiresAt: a.expiresAt + 240 }); client.renewal.mockReturnValue(null)
    await controller.confirm(); stop()
    expect(controller.snapshot().self?.expiresAt).toBe(a.expiresAt + 240)
    expect(busy).not.toContain(true)
    expect(viewer.snapshot().observation).toBe(observation)
  })
  it.each(['preview', 'confirmation'] as const)('drops the notice but keeps the session after a transient %s failure', async step => {
    const { client } = await renewing()
    if (step === 'preview') client.previewPrivado.mockRejectedValue(new RenewalDeferred())
    else {
      client.previewPrivado.mockResolvedValue(holder())
      await vi.advanceTimersByTimeAsync(1000); await flush()
      client.confirmPrivado.mockRejectedValue(new RenewalDeferred())
      await controller.confirm()
    }
    await vi.advanceTimersByTimeAsync(3000); await flush()
    const state = controller.snapshot()
    expect(state.phase).toBe('selected'); expect(state.self?.actorId).toBe(a.actorId); expect(state.renewal).toBeNull(); expect(state.error).toBeNull()
    expect(client.renewal).toHaveReturnedWith(expect.objectContaining({ requestId: id })) // Not re-adopted.
  })
  it('does not start an early renewal outside the console, where no notice is shown', async () => {
    const { client } = earlyClient()
    controller = new Controller(client as unknown as MultiBrowserAuthClient); await controller.start()
    await vi.advanceTimersByTimeAsync(290000); await flush()
    expect(client.needAccess).not.toHaveBeenCalled(); expect(controller.snapshot().renewal).toBeNull()
  })
})
