import { describe, expect, it, vi } from 'vitest'
import { access, closedJSON, liveExpiry, responseJSON } from '../protocol'

describe('bounded V2 auth response protocol', () => {
  it('rejects ambiguous duplicate keys, deep structures and trailing material', () => {
    for (const raw of ['{"mode":1,"mo\\u0064e":2}', '[0]true', '['.repeat(10) + '0' + ']'.repeat(10), '{"x":"unterminated}', '{"x":NaN}']) {
      expect(() => closedJSON(raw, 1024)).toThrow('invalid_response')
    }
    expect(closedJSON('{"x":["escaped\\"value",null,1e2,true]}', 1024)).toEqual({ x: ['escaped"value', null, 100, true] })
  })
  it('refuses nonhuman and extended credential responses rather than importing V1 identity conventions', () => {
    const value = { accessToken: 'a.b.c', tokenType: 'Bearer', actorId: 'ops:p1:' + 'A'.repeat(43),
      browserSessionId: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', principalKind: 'human', provider: 'azure',
      sourceProfile: 'azure', expiresAt: Math.floor(Date.now() / 1000) + 100 }
    expect(access(value).actorId).toBe(value.actorId)
    for (const change of [{ refreshToken: 'never' }, { actorId: 'azuread:anything' }, { principalKind: 'service' },
      { expiresAt: Math.floor(Date.now() / 1000) + 3600 }, { browserSessionId: '00000000-0000-0000-0000-000000000000' }]) {
      expect(() => access({ ...value, ...change })).toThrow('invalid_response')
    }
  })
  it('accepts a full-lifetime expiry from a server whose clock is ahead of the browser', () => {
    const now = Math.floor(Date.now() / 1000)
    // The server issues up to 300 s from its own clock; a browser a few seconds behind still accepts it.
    expect(liveExpiry(now + 300 + 30)).toBe(true)
    expect(liveExpiry(now + 300 + 299)).toBe(true)
    // Beyond lifetime plus the clock-skew allowance, and anything already expired, stays refused.
    expect(liveExpiry(now + 300 + 301)).toBe(false)
    expect(liveExpiry(now - 1)).toBe(false)
  })
  it('cancels only a response body it stopped reading early', async () => {
    const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    const body = (chunks: string[]) => {
      const stream = new ReadableStream<Uint8Array>({
        start(controller) { for (const c of chunks) controller.enqueue(new TextEncoder().encode(c)); controller.close() },
      })
      const response = new Response(stream, { headers }), source = response.body!, cancel = vi.fn()
      const getReader = source.getReader.bind(source)
      vi.spyOn(source, 'getReader').mockImplementation((() => {
        const reader = getReader(), original = reader.cancel.bind(reader)
        reader.cancel = (reason?: unknown) => { cancel(); return original(reason) }
        return reader
      }) as typeof source.getReader)
      return { response, cancel }
    }
    // A body read to its end completes on its own; cancelling it races the
    // browser's completion and reports the request as aborted.
    const complete = body(['{"ok":', 'true}'])
    await expect(responseJSON(complete.response)).resolves.toEqual({ ok: true })
    expect(complete.cancel).not.toHaveBeenCalled()
    const oversized = body([' '.repeat(24 * 1024), '{}', '{}'])
    await expect(responseJSON(oversized.response)).rejects.toThrow('invalid_response')
    expect(oversized.cancel).toHaveBeenCalledTimes(1)
  })
  it('bounds streamed response bytes before JSON parsing and refuses malformed UTF8', async () => {
    const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    await expect(responseJSON(new Response(' '.repeat(24 * 1024) + '{}', { headers }))).rejects.toThrow('invalid_response')
    await expect(responseJSON(new Response(new Uint8Array([0xff]), { headers }))).rejects.toThrow()
    await expect(responseJSON(new Response('{"ok":true}', { headers }))).resolves.toEqual({ ok: true })
  })
})
