import test from 'node:test';
import assert from 'node:assert/strict';
import {
  APPROVER_AUTH_MESSAGE, TOKEN_KEY, isApproverAuthError, readToken, requestErrorMessage, saveToken, tokenMissing,
} from '../lib/approverToken.js';
import { api } from '../lib/api.js';

const SECRET = 'unit-test-token-0123456789';

function memoryStorage() {
  const data = new Map();
  return {
    getItem: (k) => (data.has(k) ? data.get(k) : null),
    setItem: (k, v) => { data.set(k, String(v)); },
    removeItem: (k) => { data.delete(k); },
    data,
  };
}

test('the token is stored per tab under one shared key and read back', () => {
  const storage = memoryStorage();
  assert.equal(readToken(storage), '');
  assert.equal(saveToken(SECRET, storage), true);
  assert.equal(readToken(storage), SECRET);
  assert.deepEqual([...storage.data.keys()], [TOKEN_KEY]);
  assert.equal(TOKEN_KEY, 'autofixops.approverToken');   // the key the remediation panel always used
  saveToken('', storage);
  assert.equal(readToken(storage), '');
});

test('unavailable or failing storage never throws', () => {
  assert.equal(readToken(null), '');
  assert.equal(saveToken(SECRET, null), false);
  const broken = { getItem() { throw new Error('denied'); }, setItem() { throw new Error('denied'); } };
  assert.equal(readToken(broken), '');
  assert.equal(saveToken(SECRET, broken), false);
  assert.equal(readToken(), '');             // no window (server render): empty, no error
  assert.equal(saveToken(SECRET), false);
});

test('a 401 gets a fixed message; other errors keep the API text', () => {
  const byStatus = Object.assign(new Error('API error 401'), { status: 401 });
  const byDetail = new Error('APPROVER_AUTH_REQUIRED: send Authorization: Bearer <approver token>');
  for (const e of [byStatus, byDetail]) {
    assert.equal(isApproverAuthError(e), true);
    assert.equal(requestErrorMessage(e), APPROVER_AUTH_MESSAGE);
  }
  assert.match(APPROVER_AUTH_MESSAGE, /missing or not accepted/);
  const other = Object.assign(new Error('CHAOS_DISABLED: set CHAOS_K8S_ENABLED=true'), { status: 403 });
  assert.equal(isApproverAuthError(other), false);
  assert.equal(requestErrorMessage(other), 'CHAOS_DISABLED: set CHAOS_K8S_ENABLED=true');
  assert.equal(isApproverAuthError(null), false);
  assert.equal(requestErrorMessage(null), 'Request failed');
});

test('tokenMissing is true only when a token is required and none is entered', () => {
  assert.equal(tokenMissing(true, ''), true);
  assert.equal(tokenMissing(true, '   '), true);
  assert.equal(tokenMissing(true, SECRET), false);
  assert.equal(tokenMissing(false, ''), false);     // local-only API: no token needed
  assert.equal(tokenMissing(null, ''), false);      // not known yet: the API decides (401 turns it on)
});

test('chaos requests are sent without any approver token; approver actions carry it only in the header', async () => {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    calls.push({ url, options });
    return { ok: true, status: 200, json: async () => ({}) };
  };
  try {
    await api.injectKubernetesChaos('crash_loop', 'CONFIRM');
    await api.injectKubernetesChaos('reset', 'CONFIRM', SECRET);        // an extra argument is ignored
    await api.setSystemMode('SHADOW', 'reason', SECRET);
    await api.advanceRemediation('incident-1', SECRET);
  } finally {
    globalThis.fetch = realFetch;
  }
  const [chaos, reset, mode, advance] = calls;
  for (const c of [chaos, reset]) {
    assert.match(c.url, /\/api\/v1\/chaos\/kubernetes$/);
    assert.equal(c.options.method, 'POST');
    assert.equal(c.options.headers['Content-Type'], 'application/json');
    assert.equal('Authorization' in c.options.headers, false);
    assert.ok(!JSON.stringify(c).includes(SECRET));
  }
  assert.deepEqual(JSON.parse(chaos.options.body), { fault: 'crash_loop', confirmation: 'CONFIRM' });
  for (const c of [mode, advance]) {                                    // still authenticated operations
    assert.equal(c.options.headers.Authorization, `Bearer ${SECRET}`);
    assert.ok(!c.url.includes(SECRET) && !c.options.body.includes(SECRET));
  }
});

test('a rejected approver token surfaces as a 401 without echoing the token', async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: false, status: 401,
    json: async () => ({ detail: 'APPROVER_AUTH_REQUIRED: send Authorization: Bearer <approver token>' }),
  });
  let caught;
  try {
    await api.setSystemMode('ACTIVE', 'reason', SECRET);
  } catch (e) {
    caught = e;
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(caught.status, 401);
  assert.equal(isApproverAuthError(caught), true);
  assert.ok(!caught.message.includes(SECRET) && !requestErrorMessage(caught).includes(SECRET));
});
