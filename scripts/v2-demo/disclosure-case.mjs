// Disclosure cases are created and revoked in OPS with the user's Core token,
// the same requests the OPS console sends. The Explorer only reads cases: its
// read-only token is refused for case management.
import { randomUUID } from 'node:crypto';

const actorPattern = /^ops:p1:[A-Za-z0-9_-]{43}$/;

export function caseRequest({ ruleId, recipient, targets, reference, purpose, legalBasis, start, end, resources, level, minutes, now = Math.floor(Date.now() / 1000), idempotencyKey = randomUUID() }) {
  const actors = [...new Set(targets)].sort();
  if (!actorPattern.test(recipient) || !actors.length || actors.some(a => !actorPattern.test(a))) throw new Error('case actors must be OPS actor IDs');
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || !Number.isSafeInteger(minutes) || minutes < 1 || !resources.length) throw new Error('invalid case interval, expiry or resources');
  return {
    ruleId, recipientActorId: recipient, caseReference: reference, purpose, legalBasis,
    scope: { targetActors: actors, resources: [...resources].sort(), addresses: { mode: 'all-target-addresses', values: [] }, dataTime: { start, end }, level },
    expiresAt: now + minutes * 60, idempotencyKey,
  };
}

async function post(user, url, data) {
  const response = await user.context.request.post(url, { headers: { Authorization: 'Bearer ' + user.access.accessToken }, data, timeout: 30_000 });
  const status = response.status();
  const value = await response.json().catch(() => undefined);
  if (status !== 200 && status !== 201) throw new Error('OPS disclosure request failed: HTTP ' + status + (typeof value?.error === 'string' ? ' ' + value.error.slice(0, 80) : ''));
  return value;
}

export async function createCase({ user, runtime, body }) {
  const value = await post(user, runtime.opsOrigin + '/api/v1/disclosure/cases', body);
  if (typeof value?.caseId !== 'string' || !value.caseId) throw new Error('OPS returned no case ID');
  return value.caseId;
}

export async function revokeCase({ user, runtime, caseId, reason }) {
  return post(user, runtime.opsOrigin + '/api/v1/disclosure/cases/' + encodeURIComponent(caseId) + '/revoke', { reason });
}

export function explorerCaseURL(runtime, caseId) {
  return runtime.explorerOrigin + '/disclosures/cases/' + encodeURIComponent(caseId);
}
