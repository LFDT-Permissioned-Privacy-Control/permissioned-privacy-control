import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { webcrypto } from 'node:crypto'
import { NewMultiClient } from '../multiClient'
import { activeMulti, decodeMarker, deniedMulti, readMultiMarker, writeMultiMarker } from '../multiContext'
import { Candidate, multiAccess, MultiSession, proofRequired, requestUri } from '../multiProtocol'
import { access, RenewalDeferred } from '../protocol'

// Deterministic unit serialization seam only. Real origin Web Locks and cookies
// are exercised by the separate Chrome/Go HTTP qualification harness.
vi.mock('../context', async original => {
  const actual = await original<typeof import('../context')>()
  let tail = Promise.resolve()
  return { ...actual, locked: <T>(work: () => Promise<T>) => {
    const result = tail.then(work); tail = result.then(() => undefined, () => undefined); return result
  } }
})

const actorA = 'ops:p1:' + 'A'.repeat(43)
const familyA = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
const requestA = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
const pair: MultiSession = { actorId: actorA, browserSessionId: familyA, provider: 'privado', sourceProfile: 'role' }
const did = 'did:iden3:polygon:amoy:123456789ABCDEFGH'
let now: number
const pending = () => ({ ...pair, status: 'proof_required', provider: 'privado', principalKind: 'human', mode: 'renew',
  requestId: requestA, requestUri: requestUri(requestA), expiresAt: now + 200 })
const credential = () => ({ ...pair, accessToken: 'a.b.c', tokenType: 'Bearer', principalKind: 'human', expiresAt: now + 200 })
const candidate = (): Candidate => ({ status: 'candidate', requestId: requestA, holderDid: did, network: 'polygon:amoy',
  actorId: actorA, sourceProfile: 'role', proofDigest: 'sha256:' + 'a'.repeat(64), verifiedAt: now, expiresAt: now + 200 })
const response = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })
beforeEach(() => {
  now = Math.floor(Date.now() / 1000)
  localStorage.clear()
  vi.stubGlobal('location', { origin: 'https://ops.test', protocol: 'https:' })
  vi.stubGlobal('crypto', webcrypto)
})
afterEach(() => vi.unstubAllGlobals())

describe('explicit multi-provider closed protocol and marker', () => {
  it.each(['azure', 'privado'] as const)('does not start a queued %s login over a newer account', async kind => {
    const fetch = vi.fn(); vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient()
    const pendingStart = kind === 'azure' ? client.startAzureLogin('azure') : client.startPrivadoLogin('role')
    const other = { ...pair, browserSessionId: 'cccccccc-cccc-cccc-cccc-cccccccccccc' }
    writeMultiMarker(activeMulti(other))
    await expect(pendingStart).rejects.toThrow('session_changed')
    expect(fetch).not.toHaveBeenCalled(); expect(readMultiMarker()).toEqual(activeMulti(other))
  })
  it('checks the original UI owner inside the lock before writing a login marker', async () => {
    const fetch = vi.fn(); vi.stubGlobal('fetch', fetch)
    await expect(NewMultiClient().startPrivadoLogin('role', undefined, () => { throw Error('old login intent') })).rejects.toThrow('old login intent')
    expect(fetch).not.toHaveBeenCalled(); expect(readMultiMarker()).toBeNull()
  })
  it('keeps the Azure-only parser closed and rejects extended/mismatched pending identity', () => {
    expect(multiAccess(credential()).provider).toBe('privado')
    expect(() => access(credential())).toThrow('invalid_response')
    expect(proofRequired(pending()).requestId).toBe(requestA)
    for (const change of [{ accessToken: 'forbidden' }, { provider: 'azure' }, { mode: 'login' },
      { requestUri: 'https://other.test/api/v2/auth/privado/requests/' + requestA },
      { requestUri: requestUri(requestA) + '?ignored=1' }, { expiresAt: now + 1000 }, { actorId: 'did:untrusted' }]) {
      expect(() => proofRequired({ ...pending(), ...change })).toThrow('invalid_response')
    }
  })
  it('requires exact all-or-null context and disjoint flow capture, within the actual byte bound', () => {
    const marker = { ...deniedMulti(pair), pendingFlow: { kind: 'privado' as const, mode: 'renew' as const,
      requestId: requestA, sourceProfile: 'role', expiresAt: now + 200, expectedActorId: actorA, expectedSessionId: familyA } }
    expect(decodeMarker(marker)).toEqual(marker)
    for (const change of [{ version: 1 }, { actorId: null }, { sourceProfile: null }, { extra: true },
      { pendingFlow: { ...marker.pendingFlow, expectedSessionId: requestA } },
      { pendingFlow: { ...marker.pendingFlow, mode: 'login', expectedSessionId: familyA } }]) {
      expect(() => decodeMarker({ ...marker, ...change })).toThrow()
    }
    const worstProfile = '"\\'.repeat(64)
    const worst = { ...activeMulti({ ...pair, sourceProfile: worstProfile }), pendingFlow: {
      ...marker.pendingFlow, sourceProfile: worstProfile, expiresAt: Number.MAX_SAFE_INTEGER } }
    expect(new TextEncoder().encode(JSON.stringify(worst)).length).toBeLessThanOrEqual(2048)
    writeMultiMarker(worst)
    expect(readMultiMarker()).toEqual(worst)
    expect(() => decodeMarker({ ...deniedMulti(), phase: 'active' })).toThrow()
    expect(() => decodeMarker({ ...marker, pendingFlow: { ...marker.pendingFlow, proof: 'never-store' } })).toThrow()
  })
})

describe('non-authorizing continuation and explicit completion', () => {
  it('bootstraps once, preserves public UUID across reload, and never runs business work while pending', async () => {
    const fetch = vi.fn(async () => response(pending()))
    vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient()
    expect((await client.restore()).status).toBe('proof_required')
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({ mode: 'bootstrap' })
    const loaded = NewMultiClient()
    const [a, b] = await Promise.all([loaded.restore(), loaded.needAccess(pair)])
    expect(a).toEqual(b)
    expect(a.status).toBe('proof_required')
    const operation = vi.fn(async () => 'must-not-run')
    expect((await loaded.withAccess(pair, operation)).status).toBe('proof_required')
    expect(operation).not.toHaveBeenCalled()
    expect(fetch).toHaveBeenCalledTimes(1)
    const stored = localStorage.getItem('ops-v2.browser-context')!
    expect(stored).toContain(requestA)
    for (const forbidden of ['accessToken', 'proofDigest', 'holderDid', 'nonce', 'roles']) expect(stored).not.toContain(forbidden)
  })
  it('does not adopt cookieB when active markerA renews, including same-actor new-family', async () => {
    writeMultiMarker(activeMulti(pair))
    const fetch = vi.fn(async () => response({ ...pending(), browserSessionId: requestA }))
    vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient()
    await expect(client.restore()).rejects.toThrow('session_changed')
    expect(JSON.parse(fetch.mock.calls[0][1].body)).toEqual({ mode: 'renew', expectedActorId: actorA, expectedSessionId: familyA })
    expect(readMultiMarker()?.phase).toBe('require-login')
    expect(readMultiMarker()?.pendingFlow).toBeNull()
    await expect(NewMultiClient().restore()).rejects.toThrow('login_required')
    expect(fetch).toHaveBeenCalledTimes(1)
  })
  it('requires recipient preview and explicit confirmation; consumes before POST and preserves family', async () => {
    const fetch = vi.fn(async (url: string) => {
      if (url.endsWith('/renew')) return response(pending())
      if (url.endsWith('/preview')) return response(candidate())
      if (url.endsWith('/complete')) {
        // A renewal confirmation keeps the same session active, without the request.
        expect(readMultiMarker()).toEqual(activeMulti(pair))
        return response(credential())
      }
      throw new Error('unexpected route')
    })
    vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient()
    await client.restore()
    await expect(client.confirmPrivado(candidate())).rejects.toThrow('invalid_response')
    const previewed = await client.previewPrivado(requestA)
    expect(previewed.status).toBe('candidate')
    expect(fetch).toHaveBeenCalledTimes(2) // No automatic completion.
    const result = await client.confirmPrivado(previewed as Candidate)
    expect(result.browserSessionId).toBe(familyA)
    const operation = vi.fn(async () => 'once')
    expect(await client.withAccess(pair, operation)).toEqual({ status: 'completed', value: 'once' })
    expect(operation).toHaveBeenCalledTimes(1)
    await expect(client.confirmPrivado(previewed as Candidate)).rejects.toThrow('login_required')
  })
  it('leaves a hard-denied marker after ambiguous completion and reload, with no old-flow retry', async () => {
    const fetch = vi.fn(async (url: string) => {
      if (url.endsWith('/renew')) return response(pending())
      if (url.endsWith('/preview')) return response(candidate())
      throw new Error('response lost after possible commit')
    })
    vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient(); await client.restore()
    const selected = await client.previewPrivado(requestA)
    await expect(client.confirmPrivado(selected as Candidate)).rejects.toThrow('authentication_unavailable')
    expect(readMultiMarker()?.pendingFlow).toBeNull()
    await expect(NewMultiClient().restore()).rejects.toThrow('login_required')
    expect(fetch).toHaveBeenCalledTimes(3)
  })
  it('preserves selected LoginB while old AccessA is usable, then requires explicit B confirmation', async () => {
    const azure = { ...credential(), provider: 'azure', sourceProfile: 'azure' }
    const switched = { ...credential(), browserSessionId: requestA }
    const fetch = vi.fn(async (url: string) => {
      if (url.endsWith('/renew')) return response(azure)
      if (url.endsWith('/start')) return response({ requestId: requestA, requestUri: requestUri(requestA),
        sourceProfile: 'role', expiresAt: now + 200, expectedActorId: null })
      if (url.endsWith('/preview')) return response(candidate())
      return response(switched)
    })
    vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient(); await client.restore()
    await client.startPrivadoLogin('role')
    const oldPair = { ...pair, provider: 'azure' as const, sourceProfile: 'azure' }
    expect((await client.withAccess(oldPair, async () => 'A')).status).toBe('completed')
    const clock = vi.spyOn(Date, 'now').mockReturnValue((now + 198) * 1000)
    expect((await client.needAccess(oldPair)).status).toBe('login_in_progress')
    expect(fetch).toHaveBeenCalledTimes(2) // No renewal replacing chosen LoginB.
    clock.mockRestore()
    const selected = await client.previewPrivado(requestA)
    expect((await client.confirmPrivado(selected as Candidate)).browserSessionId).toBe(requestA)
    expect(readMultiMarker()?.provider).toBe('privado')
  })
  it('rejecting an unknown holder abandons the flow and old candidate cannot complete', async () => {
    const fetch = vi.fn(async (url: string) => url.endsWith('/start')
      ? response({ requestId: requestA, requestUri: requestUri(requestA), sourceProfile: 'role', expiresAt: now + 200, expectedActorId: null })
      : response(candidate()))
    vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient(); await client.startPrivadoLogin('role')
    const selected = await client.previewPrivado(requestA)
    await client.cancelPrivado(requestA)
    await expect(client.confirmPrivado(selected as Candidate)).rejects.toThrow('login_required')
    await expect(NewMultiClient().restore()).rejects.toThrow('login_required')
    expect(fetch).toHaveBeenCalledTimes(2)
  })
  it('a replacement flow or storage failure prevents completion before any network effect', async () => {
    const fetch = vi.fn(async (url: string) => url.endsWith('/renew') ? response(pending()) : response(candidate()))
    vi.stubGlobal('fetch', fetch)
    const client = NewMultiClient(); await client.restore()
    const selected = await client.previewPrivado(requestA)
    const marker = readMultiMarker()!
    writeMultiMarker({ ...marker, pendingFlow: { ...marker.pendingFlow!, requestId: familyA } } as typeof marker)
    await expect(client.confirmPrivado(selected as Candidate)).rejects.toThrow('login_required')
    writeMultiMarker(marker)
    const spy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('quota') })
    await expect(client.confirmPrivado(selected as Candidate)).rejects.toThrow('login_required')
    spy.mockRestore()
    expect(fetch).toHaveBeenCalledTimes(2)
  })
})

describe('early re-verification keeps the current token until its own expiry', () => {
  afterEach(() => vi.restoreAllMocks())
  const renewed = () => ({ ...credential(), accessToken: 'd.e.f', expiresAt: now + 400 })
  const at = (seconds: number) => vi.spyOn(Date, 'now').mockReturnValue((now + seconds) * 1000)
  const failure = (status: number, error = 'authentication_unavailable') => new Response(JSON.stringify({ error }), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })
  function server(routes: Record<string, () => unknown>) {
    const fetch = vi.fn(async (url: string) => {
      const route = Object.keys(routes).find(name => url.endsWith('/' + name))
      if (!route) throw new Error('unexpected route ' + url)
      const value = await routes[route]()
      return value instanceof Response ? value : response(value)
    })
    vi.stubGlobal('fetch', fetch); return fetch
  }
  it('asks for a fresh proof in the final minute and keeps using the still-valid token in every tab', async () => {
    let renew: () => unknown = credential
    const fetch = server({ renew: () => renew() })
    const tabA = NewMultiClient(), tabB = NewMultiClient()
    await tabA.restore(); await tabB.restore()
    expect(fetch).toHaveBeenCalledTimes(2)
    const clock = at(130)
    expect(tabA.renewDue(pair)).toBe(false)
    clock.mockReturnValue((now + 150) * 1000)
    expect(tabA.renewDue(pair)).toBe(true)
    renew = pending
    const kept = await tabA.needAccess(pair)
    expect(kept).toEqual({ status: 'access', access: expect.objectContaining({ accessToken: 'a.b.c', expiresAt: now + 200 }) })
    expect(JSON.parse(fetch.mock.calls[2][1].body)).toEqual({ mode: 'renew', expectedActorId: actorA, expectedSessionId: familyA })
    expect(readMultiMarker()).toEqual(activeMulti(pair, { kind: 'privado', mode: 'renew', requestId: requestA, sourceProfile: 'role',
      expiresAt: now + 200, expectedActorId: actorA, expectedSessionId: familyA }))
    expect(tabA.renewal(pair)?.requestId).toBe(requestA)
    expect(tabA.renewDue(pair)).toBe(false)
    expect((await tabA.needAccess(pair)).status).toBe('access')
    expect((await tabB.needAccess(pair)).status).toBe('access')
    expect(tabB.renewal(pair)?.requestId).toBe(requestA)
    expect(fetch).toHaveBeenCalledTimes(3) // No second request while the proof is pending.
    expect(localStorage.getItem('ops-v2.browser-context')).not.toContain('a.b.c')
    clock.mockReturnValue((now + 196) * 1000)
    expect((await tabA.needAccess(pair)).status).toBe('proof_required')
    expect((await tabB.needAccess(pair)).status).toBe('proof_required')
    expect(fetch).toHaveBeenCalledTimes(3)
  })
  it('swaps to the new token after the fresh proof is confirmed', async () => {
    let renew: () => unknown = credential
    server({ renew: () => renew(), preview: candidate, complete: renewed })
    const client = NewMultiClient(); await client.restore()
    at(150); renew = pending
    await client.needAccess(pair)
    const selected = await client.previewPrivado(requestA)
    expect((await client.confirmPrivado(selected as Candidate)).accessToken).toBe('d.e.f')
    expect(readMultiMarker()).toEqual(activeMulti(pair))
    expect(client.renewal(pair)).toBeNull()
    expect(await client.needAccess(pair)).toEqual({ status: 'access', access: expect.objectContaining({ accessToken: 'd.e.f' }) })
  })
  it('reports a renewal settled elsewhere only for an active same-session context', async () => {
    let renew: () => unknown = credential
    server({ renew: () => renew() })
    const client = NewMultiClient(); await client.restore()
    at(150); renew = pending
    await client.needAccess(pair)
    expect(client.renewalSettled(pair, requestA)).toBe(false)
    writeMultiMarker(activeMulti(pair))
    expect(client.renewalSettled(pair, requestA)).toBe(true)
    writeMultiMarker(deniedMulti(pair))
    expect(client.renewalSettled(pair, requestA)).toBe(false)
    writeMultiMarker(activeMulti({ ...pair, browserSessionId: requestA }))
    expect(client.renewalSettled(pair, requestA)).toBe(false)
  })
  it('retries an early renewal that only reissued the same expiry once, at half the lead', async () => {
    let renew: () => unknown = credential
    const fetch = server({ renew: () => renew() })
    const client = NewMultiClient(); await client.restore()
    const clock = at(149)
    expect(client.renewDue(pair)).toBe(false) // Lead is min(60, lifetime/2) - 10 = 50 s.
    clock.mockReturnValue((now + 150) * 1000)
    expect((await client.needAccess(pair)).status).toBe('access')
    expect(fetch).toHaveBeenCalledTimes(2)
    clock.mockReturnValue((now + 170) * 1000)
    expect(client.renewDue(pair)).toBe(false)
    clock.mockReturnValue((now + 175) * 1000)
    expect(client.renewDue(pair)).toBe(true)
    renew = pending
    expect(await client.needAccess(pair)).toEqual({ status: 'access', access: expect.objectContaining({ accessToken: 'a.b.c' }) })
    expect(client.renewal(pair)?.requestId).toBe(requestA)
    expect(fetch).toHaveBeenCalledTimes(3)
  })
  it('stops early attempts after the retry also reissued the same expiry', async () => {
    const fetch = server({ renew: credential })
    const client = NewMultiClient(); await client.restore()
    const clock = at(150); await client.needAccess(pair)
    clock.mockReturnValue((now + 175) * 1000); await client.needAccess(pair)
    expect(fetch).toHaveBeenCalledTimes(3)
    clock.mockReturnValue((now + 190) * 1000)
    expect(client.renewDue(pair)).toBe(false); await client.needAccess(pair)
    expect(fetch).toHaveBeenCalledTimes(3)
  })
  it('keeps the same session active while an early renewal or its confirmation is in flight', async () => {
    let renew: () => unknown = credential, seen: unknown[] = []
    server({ renew: () => { seen.push(readMultiMarker()); return renew() }, preview: candidate,
      complete: () => { seen.push(readMultiMarker()); return renewed() } })
    const client = NewMultiClient(); await client.restore(); seen = []
    at(150); renew = pending
    await client.needAccess(pair)
    const selected = await client.previewPrivado(requestA)
    await client.confirmPrivado(selected as Candidate)
    expect(seen).toEqual([activeMulti(pair), activeMulti(pair)])
  })
  it.each([['a server error', () => failure(503)], ['rate limiting', () => failure(429)], ['a network failure', () => { throw new TypeError('network') }]])(
    'keeps the still-valid token after %s in the early renewal', async (_name, error) => {
      let renew: () => unknown = credential
      const fetch = server({ renew: () => renew() })
      const client = NewMultiClient(); await client.restore()
      const clock = at(150); renew = error
      expect(await client.needAccess(pair)).toEqual({ status: 'access', access: expect.objectContaining({ accessToken: 'a.b.c' }) })
      expect(readMultiMarker()).toEqual(activeMulti(pair))
      expect(client.renewDue(pair)).toBe(false)
      clock.mockReturnValue((now + 196) * 1000); renew = pending
      expect((await client.needAccess(pair)).status).toBe('proof_required') // Ordinary behaviour at real expiry.
      expect(fetch).toHaveBeenCalledTimes(3)
    })
  it.each([['unauthorized', 'authentication_unavailable'], ['reauthentication_required', 'login_required'], ['session_changed', 'session_changed'], ['redirect', 'authentication_unavailable']])(
    'fails closed when the early renewal is explicitly denied (%s)', async (error, code) => {
      let renew: () => unknown = credential
      server({ renew: () => renew() })
      const client = NewMultiClient(); await client.restore()
      at(150); renew = () => error === 'redirect' ? new Response(null, { status: 302, headers: { Location: 'https://gateway.test/login' } }) : failure(error === 'unauthorized' ? 401 : 403, error)
      await expect(client.needAccess(pair)).rejects.toThrow(code)
      expect(readMultiMarker()).toEqual(deniedMulti(pair))
      await expect(client.needAccess(pair)).rejects.toThrow()
    })
  it('a transient preview failure keeps the token and the request; an explicit one signs out', async () => {
    let renew: () => unknown = credential, previewed: () => unknown = () => failure(503)
    server({ renew: () => renew(), preview: () => previewed() })
    const client = NewMultiClient(); await client.restore()
    at(150); renew = pending
    await client.needAccess(pair)
    const marker = readMultiMarker()
    await expect(client.previewPrivado(requestA)).rejects.toBeInstanceOf(RenewalDeferred)
    expect(readMultiMarker()).toEqual(marker)
    expect((await client.needAccess(pair)).status).toBe('access')
    previewed = () => failure(409, 'session_changed')
    await expect(client.previewPrivado(requestA)).rejects.toThrow('session_changed')
    expect(readMultiMarker()).toEqual(deniedMulti(pair))
  })
  it('after a transient preview failure, renews early once more when another tab settled the request', async () => {
    let renew: () => unknown = credential
    const fetch = server({ renew: () => renew(), preview: () => failure(503) })
    const client = NewMultiClient(); await client.restore()
    at(150); renew = pending
    await client.needAccess(pair)
    await expect(client.previewPrivado(requestA)).rejects.toBeInstanceOf(RenewalDeferred)
    expect(client.renewDue(pair)).toBe(false) // Still pending elsewhere: keep waiting.
    writeMultiMarker(activeMulti(pair)) // Another tab confirmed the proof.
    expect(client.renewDue(pair)).toBe(true)
    renew = renewed
    expect(await client.needAccess(pair)).toEqual({ status: 'access', access: expect.objectContaining({ accessToken: 'd.e.f' }) })
    expect(fetch.mock.calls.filter(([url]) => String(url).endsWith('/renew'))).toHaveLength(3)
    expect(client.renewDue(pair)).toBe(false)
  })
  it('makes that extra early renewal only once', async () => {
    let renew: () => unknown = credential
    const fetch = server({ renew: () => renew(), preview: () => failure(503) })
    const client = NewMultiClient(); await client.restore()
    at(150); renew = pending
    await client.needAccess(pair)
    await expect(client.previewPrivado(requestA)).rejects.toBeInstanceOf(RenewalDeferred)
    writeMultiMarker(activeMulti(pair)); renew = credential
    await client.needAccess(pair)
    expect(client.renewDue(pair)).toBe(false); await client.needAccess(pair)
    expect(fetch.mock.calls.filter(([url]) => String(url).endsWith('/renew'))).toHaveLength(3)
  })
  it('a transient confirmation failure keeps the token without reusing the request; an explicit one signs out', async () => {
    for (const [completed, expected] of [[() => failure(503), 'deferred'], [() => failure(401, 'unauthorized'), 'denied']] as const) {
      localStorage.clear()
      let renew: () => unknown = credential
      server({ renew: () => renew(), preview: candidate, complete: completed })
      const client = NewMultiClient(); await client.restore()
      const clock = at(150); renew = pending
      await client.needAccess(pair)
      const selected = await client.previewPrivado(requestA)
      if (expected === 'deferred') {
        await expect(client.confirmPrivado(selected as Candidate)).rejects.toBeInstanceOf(RenewalDeferred)
        expect(readMultiMarker()).toEqual(activeMulti(pair))
        expect(await client.needAccess(pair)).toEqual({ status: 'access', access: expect.objectContaining({ accessToken: 'a.b.c' }) })
        expect(client.renewDue(pair)).toBe(false)
      } else {
        await expect(client.confirmPrivado(selected as Candidate)).rejects.toThrow('authentication_unavailable')
        expect(readMultiMarker()).toEqual(deniedMulti(pair))
      }
      clock.mockRestore()
    }
  })
})
