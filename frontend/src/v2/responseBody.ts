// readBoundedBody reads a whole response body as UTF-8 text through its stream
// reader, so the caller keeps its byte bound and can check its state after
// every chunk.
//
// A body read to its end only through a stream reader can finish before the
// browser has processed the request's completion; the browser then reports
// the finished request as cancelled. A clone of the response, drained by the
// browser itself, keeps the request finishing normally. Because the clone
// keeps downloading, every failure calls stop, which must abort the request.
export async function readBoundedBody(response: Response, max: number, stop: () => void, check: () => void, tooLarge: () => Error): Promise<string> {
  const settled = typeof response.clone === 'function' ? response.clone().arrayBuffer().then(() => undefined, () => undefined) : undefined
  const reader = response.body!.getReader(), decoder = new TextDecoder('utf-8', { fatal: true })
  let raw = '', count = 0, ended = false
  try {
    for (;;) {
      const item = await reader.read()
      check()
      if (item.done) { ended = true; break }
      count += item.value.byteLength
      if (count > max) throw tooLarge()
      raw += decoder.decode(item.value, { stream: true })
    }
    raw += decoder.decode()
    check()
  } catch (error) {
    stop()
    throw error
  } finally {
    // Cancel only a body left unread; cancelling a finished one would also
    // report the request as cancelled.
    if (!ended) void reader.cancel().catch(() => undefined)
    reader.releaseLock()
  }
  await settled
  return raw
}
