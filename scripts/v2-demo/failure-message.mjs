// The first line of a failure, safe to print in CI. Playwright appends a call
// log with request headers after the first line, so only that line is kept.
// URLs keep their origin and path; token-like values are redacted; hex hashes
// and addresses stay readable.
export function failureMessage(error) {
  const raw = error instanceof Error ? error.message : typeof error === 'string' ? error : '';
  let line = raw.split('\n', 1)[0];
  line = line.replace(/https?:\/\/[^\s'"<>)]+/g, value => {
    try { const url = new URL(value); return url.origin + url.pathname; } catch { return '[url]'; }
  });
  line = line.replace(/[A-Za-z0-9_.-]{32,}/g, value => /^0x[0-9a-fA-F]+$/.test(value) ? value : '[redacted]');
  return line.slice(0, 300);
}
