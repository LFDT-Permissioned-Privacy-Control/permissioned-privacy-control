import test from 'node:test';
import assert from 'node:assert/strict';
import { failureMessage } from './failure-message.mjs';

test('keeps the first line of a network error and drops the call log', () => {
  const error = new Error('apiRequestContext.get: socket hang up\nCall log:\n  - → GET https://localhost:1/api/v2/eth/addresses\n    - authorization: Bearer abc.def.ghi');
  assert.equal(failureMessage(error), 'apiRequestContext.get: socket hang up');
});

test('reduces URLs to origin and path', () => {
  const error = new Error('apiRequestContext.get: connect ECONNREFUSED at https://localhost:42561/api/v2/auth/privado/requests/abc?token=secret#frag');
  assert.equal(failureMessage(error), 'apiRequestContext.get: connect ECONNREFUSED at https://localhost:42561/api/v2/auth/privado/requests/abc');
});

test('redacts token-like values', () => {
  const jwt = 'eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2lnbmF0dXJlc2ln';
  const long = 'A'.repeat(40);
  const message = failureMessage(new Error(`input ${jwt} and ${long} and 0x${'ab'.repeat(32)}`));
  assert.ok(!message.includes(jwt) && !message.includes(long), message);
  assert.match(message, /\[redacted\].*\[redacted\]/);
  assert.ok(message.includes('0x' + 'ab'.repeat(32)), 'hashes and addresses stay readable');
});

test('bounds the length and tolerates non-errors', () => {
  assert.equal(failureMessage(new Error('word '.repeat(200))).length, 300);
  assert.equal(failureMessage(undefined), '');
  assert.equal(failureMessage('plain'), 'plain');
});
