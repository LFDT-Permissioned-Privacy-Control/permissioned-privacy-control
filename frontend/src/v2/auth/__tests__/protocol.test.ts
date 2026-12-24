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
  it('stops the request only when it abandons the body', async () => {
    const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    const stream = (chunks: string[]) => new Response(new ReadableStream<Uint8Array>({
      start(controller) { for (const c of chunks) controller.enqueue(new TextEncoder().encode(c)); controller.close() },
    }), { headers })
    const finished = vi.fn()
    await expect(responseJSON(stream(['{"ok":', 'true}']), finished)).resolves.toEqual({ ok: true })
    expect(finished).not.toHaveBeenCalled()
    const oversized = vi.fn()
    await expect(responseJSON(stream([' '.repeat(24 * 1024), '{}', '{}']), oversized)).rejects.toThrow('invalid_response')
    expect(oversized).toHaveBeenCalledOnce()
  })
  it('bounds streamed response bytes before JSON parsing and refuses malformed UTF8', async () => {
    const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    await expect(responseJSON(new Response(' '.repeat(24 * 1024) + '{}', { headers }))).rejects.toThrow('invalid_response')
    await expect(responseJSON(new Response(new Uint8Array([0xff]), { headers }))).rejects.toThrow()
    await expect(responseJSON(new Response('{"ok":true}', { headers }))).resolves.toEqual({ ok: true })
  })
})
