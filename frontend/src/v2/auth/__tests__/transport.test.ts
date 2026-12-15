import { afterEach, describe, expect, it, vi } from 'vitest'
import { requestAuth } from '../transport'
import { AuthError, TransientAuthError } from '../protocol'

const json = (status: number, value: unknown) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })
function answer(value: Response | Error | DOMException) {
  const fetch = vi.fn(async () => { if (value instanceof Error || value instanceof DOMException) throw value; return value as Response })
  vi.stubGlobal('fetch', fetch); return fetch
}
async function failure(_value: Response | Error | DOMException): Promise<unknown> {
  try { await requestAuth('renew', { mode: 'bootstrap' }) } catch (error) { return error }
  throw Error('request unexpectedly succeeded')
}
afterEach(() => vi.unstubAllGlobals())

describe('auth transport failure classes', () => {
  it('does not follow redirects', async () => {
    const fetch = answer(json(200, {}))
    await requestAuth('renew', { mode: 'bootstrap' })
    expect(fetch.mock.calls[0][1]).toMatchObject({ redirect: 'manual' })
  })
  it.each([
    ['a redirect from an upstream gateway', () => new Response(null, { status: 302, headers: { Location: 'https://gateway.test/login' } })],
    ['an opaque redirect', () => ({ type: 'opaqueredirect', status: 0, redirected: false, headers: new Headers(), body: null }) as unknown as Response],
    ['a broker error that is not transient', () => json(500, { error: 'forbidden' })],
    ['an explicit denial', () => json(401, { error: 'reauthentication_required' })],
  ])('treats %s as a denial, not a transient failure', async (_name, response) => {
    answer(response())
    const error = await failure(response())
    expect(error).toBeInstanceOf(AuthError); expect(error).not.toBeInstanceOf(TransientAuthError)
  })
  it.each([
    ['a gateway 502 page', () => new Response('<html>bad gateway</html>', { status: 502, headers: { 'Content-Type': 'text/html' } })],
    ['the broker being busy', () => json(503, { error: 'busy' })],
    ['the broker being unavailable', () => json(503, { error: 'authentication_unavailable' })],
    ['rate limiting', () => new Response('slow down', { status: 429 })],
    ['a network failure', () => new TypeError('failed to fetch')],
    ['a timeout', () => new DOMException('timed out', 'TimeoutError')],
  ])('treats %s as transient', async (_name, value) => {
    answer(value())
    expect(await failure(value())).toBeInstanceOf(TransientAuthError)
  })
})
