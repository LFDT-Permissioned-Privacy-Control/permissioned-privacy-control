import test from 'node:test';
import assert from 'node:assert/strict';
import { caseRequest, createCase, revokeCase, explorerCaseURL } from './disclosure-case.mjs';

const admin = 'ops:p1:' + 'A'.repeat(43), deployer = 'ops:p1:' + 'B'.repeat(43);
const runtime = { opsOrigin: 'https://ops.test', explorerOrigin: 'https://explorer.test' };

test('builds the same case request the OPS console sends', () => {
  const request = caseRequest({ ruleId: 'demo-auditor', recipient: admin, targets: [deployer, deployer], reference: 'DEMO-1', purpose: 'p', legalBasis: 'l', start: 10, end: 20, resources: ['transactions', 'events'], level: 'full', minutes: 15, now: 1000, idempotencyKey: '11111111-1111-4111-8111-111111111111' });
  assert.deepEqual(request, { ruleId: 'demo-auditor', recipientActorId: admin, caseReference: 'DEMO-1', purpose: 'p', legalBasis: 'l', scope: { targetActors: [deployer], resources: ['events', 'transactions'], addresses: { mode: 'all-target-addresses', values: [] }, dataTime: { start: 10, end: 20 }, level: 'full' }, expiresAt: 1900, idempotencyKey: '11111111-1111-4111-8111-111111111111' });
  assert.throws(() => caseRequest({ ruleId: 'r', recipient: admin, targets: [], reference: 'x', purpose: 'p', legalBasis: 'l', start: 1, end: 2, resources: ['events'], level: 'full', minutes: 1 }));
  assert.throws(() => caseRequest({ ruleId: 'r', recipient: admin, targets: [deployer], reference: 'x', purpose: 'p', legalBasis: 'l', start: 3, end: 2, resources: ['events'], level: 'full', minutes: 1 }));
});

function fakeUser(responses) {
  const calls = [];
  return { calls, access: { accessToken: 'core-token', actorId: admin }, context: { request: { post: async (url, options) => { calls.push({ url, options }); const r = responses.shift(); return { status: () => r.status, json: async () => r.body }; } } } };
}

test('creates and revokes through OPS with the Core token, never the Explorer', async () => {
  const user = fakeUser([{ status: 201, body: { caseId: 'c-1' } }, { status: 200, body: { caseId: 'c-1', status: 'revoked' } }]);
  const body = caseRequest({ ruleId: 'demo-auditor', recipient: admin, targets: [deployer], reference: 'DEMO-2', purpose: 'p', legalBasis: 'l', start: 1, end: 2, resources: ['events'], level: 'full', minutes: 15, now: 1 });
  assert.equal(await createCase({ user, runtime, body }), 'c-1');
  await revokeCase({ user, runtime, caseId: 'c-1', reason: 'done' });
  assert.deepEqual(user.calls.map(c => c.url), ['https://ops.test/api/v1/disclosure/cases', 'https://ops.test/api/v1/disclosure/cases/c-1/revoke']);
  for (const call of user.calls) assert.equal(call.options.headers.Authorization, 'Bearer core-token');
  assert.deepEqual(user.calls[1].options.data, { reason: 'done' });
  assert.equal(explorerCaseURL(runtime, 'c-1'), 'https://explorer.test/disclosures/cases/c-1');
});

test('fails loudly when OPS refuses the case', async () => {
  const user = fakeUser([{ status: 403, body: { error: 'explorer_token_not_permitted' } }]);
  const body = caseRequest({ ruleId: 'demo-auditor', recipient: admin, targets: [deployer], reference: 'DEMO-3', purpose: 'p', legalBasis: 'l', start: 1, end: 2, resources: ['events'], level: 'full', minutes: 15, now: 1 });
  await assert.rejects(createCase({ user, runtime, body }), /HTTP 403/);
});
