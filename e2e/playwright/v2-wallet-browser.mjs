import assert from 'node:assert/strict'
import { chromium } from '@playwright/test'
import { browserChannel } from './v2-browser-options.mjs'
import { privateKeyToAccount } from '../../frontend/node_modules/viem/_esm/accounts/index.js'
import { hexToString } from '../../frontend/node_modules/viem/_esm/utils/encoding/fromHex.js'

const [ops, app, instant] = process.argv.slice(2)
assert.match(ops ?? '', /^https:\/\/ops\.test:[0-9]+$/)
assert.match(app ?? '', /^https:\/\/app\.test:[0-9]+$/)
const accounts = ['17', '18', '19', '20'].map(byte => privateKeyToAccount('0x' + byte.repeat(32)))
const addresses = accounts.map(account => account.address.toLowerCase())
const browser = await chromium.launch({ channel: browserChannel, headless: true, args: ['--host-resolver-rules=MAP ops.test 127.0.0.1,MAP app.test 127.0.0.1', '--no-proxy-server'] })
const context = await browser.newContext({ ignoreHTTPSErrors: true }) // Owned fixture TLS only.
let subject = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', held = null, waiting = null, stage = 'startup'
let verifications = 0, cases = 0
const note = label => { cases++; process.stdout.write(`PASS ${label}\n`) }
// Only browser requests to OPS can link: the Explorer forwards no wallet change.
context.on('request', request => { const url = new URL(request.url()); if (url.origin === ops && url.pathname.endsWith('/eth/link/verify')) verifications++ })
await context.exposeBinding('__ownedWalletRequest', async (_binding, args) => {
  if (args.method === 'eth_accounts' || args.method === 'eth_requestAccounts') return addresses
  assert.equal(args.method, 'personal_sign')
  assert.ok(Array.isArray(args.params) && args.params.length === 2)
  const signer = accounts.find(account => account.address.toLowerCase() === args.params[1])
  assert.ok(signer); assert.match(args.params[0], /^0x[0-9a-f]+$/)
  const message = hexToString(args.params[0])
  assert.ok(message.startsWith('OPS wallet link v1\nService: https://ops.test\nNetwork: sha256:'))
  assert.ok(message.endsWith('This does not authorize a transaction.'))
  if (held) { const release = held; held = null; waiting = release; await release.promise; waiting = null }
  return signer.signMessage({ message: { raw: args.params[0] } })
})
await context.addInitScript(() => {
  const listeners = new Map()
  window.ethereum = {
    request: args => window.__ownedWalletRequest(args),
    on: (name, callback) => { if (!listeners.has(name)) listeners.set(name, new Set()); listeners.get(name).add(callback) },
    removeListener: (name, callback) => listeners.get(name)?.delete(callback),
  }
})
const localOPS = ops.replace('ops.test', '127.0.0.1')
await context.route('https://login.microsoftonline.com/**', async route => {
  const authorization = new URL(route.request().url())
  const response = await context.request.post(localOPS + '/__test/wallet-identity', { headers: { Host: new URL(ops).host, Origin: ops }, data: { AuthorizationURL: authorization.href, Subject: subject } })
  assert.equal(response.status(), 204)
  const callback = new URL(ops + '/auth/azure/callback')
  callback.searchParams.set('state', authorization.searchParams.get('state')); callback.searchParams.set('code', 'owned-wallet-browser-code')
  await route.fulfill({ status: 302, headers: { Location: callback.href }, body: '' })
})
const page = await context.newPage()
await page.clock.install({ time: Date.parse(instant) })
const panel = p => p.getByRole('region', { name: 'Your wallet links' })
// The OPS account page owns wallet changes; the Explorer only lists links.
const choose = async (p, address) => {
  await panel(p).getByRole('button', { name: 'Link Wallet', exact: true }).click()
  await panel(p).getByRole('button', { name: address, exact: true }).click()
  await panel(p).getByRole('button', { name: 'Sign ownership proof', exact: true }).click()
}
const hold = () => {
  let resolve
  const promise = new Promise(r => { resolve = r })
  held = { promise, resolve }; return held
}
const waitHeld = async () => { for (let i = 0; i < 100 && !waiting; i++) await page.waitForTimeout(25); assert.ok(waiting) }
try {
  process.stdout.write(`Owned actual built wallet paths / Chrome ${browser.version()}; controlled EIP1193 and real EIP191, not a physical extension deployment\n`)
  stage = 'app-login'; await page.goto(app)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await page.getByRole('button', { name: /Sign in with Azure/ }).click()
  await page.getByRole('button', { name: 'Continue to application', exact: true }).click(); await page.waitForURL(app + '/')
  const actorA = await page.locator('[data-field=app-actor]').textContent()
  stage = 'app-read-only'; await page.goto(app + '/wallets'); await panel(page).waitFor()
  assert.equal(await panel(page).getByRole('link', { name: 'Manage wallet links in OPS' }).getAttribute('href'), ops + '/login')
  for (const name of ['Link wallet', 'Link Wallet', 'Unlink', 'Confirm link']) assert.equal(await page.getByRole('button', { name, exact: true }).count(), 0)
  for (const [method, path] of [['POST', '/api/eth/link/challenge'], ['POST', '/api/eth/link/verify'], ['DELETE', '/api/eth/addresses/' + addresses[0]]]) {
    const response = await page.request.fetch(app + path, { method, headers: { Origin: app, 'Content-Type': 'application/json' }, data: method === 'POST' ? { address: addresses[0] } : undefined })
    assert.ok(response.status() >= 400, method + ' ' + path + ' accepted by the Explorer')
  }
  note('Explorer read-only session lists own links and exposes no wallet change; OPS account page is linked')
  stage = 'central-link'; const central = await context.newPage(); await central.clock.install({ time: Date.parse(instant) }); await central.goto(ops + '/login')
  await central.locator('[data-field=actorId]').waitFor(); assert.equal(await central.locator('[data-field=actorId]').textContent(), actorA)
  for (const address of [addresses[0], addresses[1]]) {
    await choose(central, address); await panel(central).getByRole('button', { name: 'Confirm link', exact: true }).click()
    await panel(central).getByText(address, { exact: true }).waitFor()
  }
  note('OPS account page links actual signed ownership with the original Core bearer')
  stage = 'app-refresh'; await page.bringToFront(); await panel(page).getByRole('button', { name: 'Refresh links', exact: true }).click()
  for (const address of [addresses[0], addresses[1]]) await panel(page).getByText(address, { exact: true }).waitFor()
  note('Explorer lists the links made in OPS from the same actual wallet store')
  stage = 'central-same-pair-held'; const centralHold = hold(); await central.bringToFront(); await choose(central, addresses[2]); await waitHeld()
  const beforeCentral = verifications
  const renewal = await context.newPage(); await renewal.clock.install({ time: Date.parse(instant) }); await renewal.goto(ops + '/login')
  await renewal.locator('[data-field=actorId]').waitFor()
  await central.waitForFunction(() => !document.querySelector('[aria-label="Your wallet links"] pre'))
  centralHold.resolve(); await central.waitForTimeout(100)
  assert.equal(await panel(central).getByRole('button', { name: 'Confirm link', exact: true }).count(), 0)
  assert.equal(await central.locator('[data-field=actorId]').textContent(), actorA); assert.equal(verifications, beforeCentral)
  note('actual native same-pair renewal events clear central held proof without changing the selected identity')
  stage = 'central-unlink'; await central.bringToFront(); await central.reload(); await central.locator('[data-field=actorId]').waitFor()
  await panel(central).getByTestId('linked-address').filter({ hasText: addresses[0] }).getByRole('button', { name: 'Unlink', exact: true }).click()
  await panel(central).getByRole('button', { name: 'Confirm permanent unlink', exact: true }).click()
  await panel(central).getByTestId('linked-address').filter({ hasText: addresses[0] }).waitFor({ state: 'detached' })
  await panel(central).getByRole('button', { name: 'Link Wallet', exact: true }).click(); await panel(central).getByRole('button', { name: addresses[0], exact: true }).click()
  await panel(central).getByRole('alert').filter({ hasText: 'Wallet state conflict' }).waitFor()
  assert.equal(await central.locator('[data-field=actorId]').textContent(), actorA)
  note('terminal native revocation in OPS survives refresh; business409 does not clear authentication')
  stage = 'app-account-switch'; await page.bringToFront(); await panel(page).getByRole('button', { name: 'Refresh links', exact: true }).click()
  await panel(page).getByText(addresses[1], { exact: true }).waitFor()
  assert.equal(await panel(page).getByText(addresses[0], { exact: true }).count(), 0)
  subject = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
  await renewal.getByRole('button', { name: /Sign in with Azure/ }).click(); await renewal.locator('[data-field=actorId]').waitFor()
  await renewal.goto(app); await renewal.getByRole('button', { name: 'Switch account', exact: true }).click(); await renewal.getByRole('button', { name: 'Continue to application', exact: true }).click(); await renewal.waitForURL(app + '/')
  assert.notEqual(await renewal.locator('[data-field=app-actor]').textContent(), actorA)
  await page.getByRole('button', { name: 'Use the current app session', exact: true }).waitFor()
  assert.equal(await page.locator('[data-field=app-actor]').count(), 0)
  assert.equal(await page.getByText(addresses[1], { exact: true }).count(), 0)
  note('actual app activation change clears the private wallet list of the previous account')
  assert.equal(verifications, 2)
  process.stdout.write(`PASS owned wallet cases=${cases}; exactly two successful verify requests, both from OPS; SQL assertions follow in Go\n`)
} catch (error) {
  const category = error?.message?.includes('strict mode violation') ? 'locator_strict' : error?.name ?? 'failure'
  process.stderr.write(`Owned wallet browser FAILED stage=${stage}; category=${category}\n`)
  process.exitCode = 1
} finally {
  held?.resolve(); waiting?.resolve(); await browser.close()
}
