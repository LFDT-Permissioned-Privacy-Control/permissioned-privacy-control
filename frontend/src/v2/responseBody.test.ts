import { describe, expect, it, vi } from 'vitest'
import { readBoundedBody } from './responseBody'

const tooLarge = () => Error('too large')
function streamed(chunks: Uint8Array[], close = true) {
  let canceled = false
  const body = new ReadableStream<Uint8Array>({
    start(controller) { for (const c of chunks) controller.enqueue(c); if (close) controller.close() },
    cancel() { canceled = true },
  })
  return { response: new Response(body), canceled: () => canceled }
}
const bytes = (text: string) => new TextEncoder().encode(text)

describe('readBoundedBody', () => {
  // Read only through a stream reader, a body can reach its end before the
  // browser has processed the request's completion; the browser then reports
  // the finished request as cancelled. A clone drained by the browser keeps the
  // request finishing normally while the reader keeps the byte bound.
  it('drains a clone of the response alongside the bounded reader', async () => {
    const { response } = streamed([bytes('{"ok":'), bytes('true}')])
    const clone = vi.spyOn(response, 'clone')
    await expect(readBoundedBody(response, 64, () => {}, () => {}, tooLarge)).resolves.toBe('{"ok":true}')
    expect(clone).toHaveBeenCalledOnce()
  })

  it('does not cancel a body read to its end', async () => {
    const { response, canceled } = streamed([bytes('{}')])
    const stop = vi.fn()
    await readBoundedBody(response, 64, stop, () => {}, tooLarge)
    expect(canceled()).toBe(false)
    expect(stop).not.toHaveBeenCalled()
  })

  it('stops the request when the body exceeds the bound, even if it never ends', async () => {
    const { response } = streamed([new Uint8Array(65)], false)
    const stop = vi.fn()
    await expect(readBoundedBody(response, 64, stop, () => {}, tooLarge)).rejects.toThrow('too large')
    expect(stop).toHaveBeenCalledOnce()
  })

  it('stops the request when a per-chunk check fails', async () => {
    const { response } = streamed([bytes('{"private":"old-owner"}')], false)
    const stop = vi.fn()
    await expect(readBoundedBody(response, 1024, stop, () => { throw Error('owner changed') }, tooLarge)).rejects.toThrow('owner changed')
    expect(stop).toHaveBeenCalledOnce()
  })

  it('refuses malformed UTF-8', async () => {
    const { response } = streamed([new Uint8Array([0xff])])
    await expect(readBoundedBody(response, 64, () => {}, () => {}, tooLarge)).rejects.toThrow()
  })

  it('reads a response object without clone, as some callers and tests supply', async () => {
    const reader = { read: vi.fn().mockResolvedValueOnce({ done: false, value: bytes('{}') }).mockResolvedValueOnce({ done: true }), cancel: vi.fn(async () => {}), releaseLock: vi.fn() }
    const response = { body: { getReader: () => reader } } as unknown as Response
    await expect(readBoundedBody(response, 64, () => {}, () => {}, tooLarge)).resolves.toBe('{}')
    expect(reader.cancel).not.toHaveBeenCalled()
    expect(reader.releaseLock).toHaveBeenCalledOnce()
  })
})
