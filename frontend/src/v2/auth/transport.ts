import { AuthError, object, responseJSON, TransientAuthError } from './protocol'

// Both explicit helper versions use the same bounded same-origin transport.
// This never reads renewal/recipient cookies or follows a provider redirect.
export async function requestAuth(path: string, body?: unknown): Promise<unknown> {
  let response: Response
  const abort = new AbortController(), stop = () => abort.abort()
  try {
    response = await fetch('/api/v2/auth/' + path, {
    method: body === undefined ? 'GET' : 'POST', mode: 'same-origin',
    credentials: 'same-origin', redirect: 'manual', cache: 'no-store',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.any([AbortSignal.timeout(25000), abort.signal]),
    })
  } catch { throw new TransientAuthError() } // No response: network failure or timeout.
  // A redirect means something other than the broker answered, such as an
  // upstream sign-in gateway. That is a denial, never a transient failure.
  if (response.type === 'opaqueredirect' || response.status >= 300 && response.status < 400) throw new AuthError('authentication_unavailable')
  if (path === 'logout' && response.status === 204 && response.headers.get('Cache-Control') === 'no-store') return undefined
  if (response.status === 429) throw new TransientAuthError()
  if (response.status >= 500) {
    // A non-JSON body comes from infrastructure in front of the broker. The
    // broker's own 5xx is transient only when it says so.
    let code: unknown
    try { code = object(await responseJSON(response, stop), ['error']).error } catch { throw new TransientAuthError() }
    if (code === 'authentication_unavailable' || code === 'busy') throw new TransientAuthError()
    throw new AuthError('authentication_unavailable')
  }
  const data = await responseJSON(response, stop)
  if (response.status !== 200) {
    const value = object(data, ['error'])
    if (value.error === 'session_changed') throw new AuthError('session_changed')
    if (value.error === 'reauthentication_required') throw new AuthError('login_required')
    throw new AuthError('authentication_unavailable')
  }
  if (path === 'logout') throw new AuthError('invalid_response')
  return data
}
