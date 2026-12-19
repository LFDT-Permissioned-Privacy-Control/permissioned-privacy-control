// A matching response whose body arrived in full, read at once. waitForResponse
// resolves on the headers; reading the body afterwards fails when the app has
// cancelled the request or the browser has already dropped the body. The result
// offers the Response methods the walkthrough scripts use.
export function finishedResponse(page, predicate, options = {}) {
  return page.waitForEvent('requestfinished', { ...options, predicate: async request => {
    const response = await request.response();
    return !!response && predicate(response);
  } }).then(async request => {
    const response = await request.response(), body = await response.body();
    return { status: () => response.status(), headers: () => response.headers(), url: () => response.url(), request: () => request,
      body: async () => body, text: async () => body.toString('utf8'), json: async () => JSON.parse(body.toString('utf8')) };
  });
}
