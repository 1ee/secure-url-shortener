const test = require('node:test');
const assert = require('node:assert');
const { requireRole } = require('../src/middleware/rbac');

function mockRes() {
  const res = {};
  res.statusCode = null;
  res.body = null;
  res.status = (code) => { res.statusCode = code; return res; };
  res.json = (body) => { res.body = body; return res; };
  return res;
}

test('requireRole allows a matching role through', () => {
  const mw = requireRole('admin');
  const req = { user: { id: 'u1', role: 'admin' } };
  const res = mockRes();
  let nextCalled = false;
  mw(req, res, () => { nextCalled = true; });
  assert.strictEqual(nextCalled, true);
  assert.strictEqual(res.statusCode, null);
});

test('requireRole rejects a non-matching role with 403', () => {
  const mw = requireRole('admin');
  const req = { user: { id: 'u2', role: 'user' } };
  const res = mockRes();
  let nextCalled = false;
  mw(req, res, () => { nextCalled = true; });
  assert.strictEqual(nextCalled, false);
  assert.strictEqual(res.statusCode, 403);
});

test('requireRole rejects an unauthenticated request with 401', () => {
  const mw = requireRole('admin');
  const req = {}; // no req.user — requireAuth didn't run or failed
  const res = mockRes();
  let nextCalled = false;
  mw(req, res, () => { nextCalled = true; });
  assert.strictEqual(nextCalled, false);
  assert.strictEqual(res.statusCode, 401);
});
