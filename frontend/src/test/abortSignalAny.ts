// jsdom lacks the AbortSignal.any combinator that the V2 transports use; this
// keeps abort behaviour in tests. Production uses the browser's own API.
if (!AbortSignal.any) Object.defineProperty(AbortSignal, 'any', { configurable: true, value: (signals: AbortSignal[]) => {
  const abort = new AbortController()
  for (const signal of signals) { if (signal.aborted) abort.abort(); else signal.addEventListener('abort', () => abort.abort(), { once: true }) }
  return abort.signal
} })

export {}
