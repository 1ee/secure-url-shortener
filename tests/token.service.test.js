process.env.JWT_ACCESS_SECRET = 'a'.repeat(64);
process.env.JWT_REFRESH_SECRET = 'b'.repeat(64);

const test = require('node:test');
const assert = require('node:assert');
const tokenService = require('../src/services/token.service');

test('issues and verifies an access token', () => {
  const access = tokenService.signAccessToken({ id: 'u1', role: 'user' });
  const payload = tokenService.verifyAccessToken(access);
  assert.strictEqual(payload.sub, 'u1');
  assert.strictEqual(payload.role, 'user');
});

test('rotates a refresh token successfully on first use', () => {
  const { token } = tokenService.issueRefreshToken({ id: 'u2' });
  const result = tokenService.rotateRefreshToken(token);
  assert.strictEqual(result.userId, 'u2');
  assert.ok(result.refreshToken);
});

test('detects reuse of an already-rotated refresh token and revokes the family', () => {
  const { token } = tokenService.issueRefreshToken({ id: 'u3' });

  // First rotation succeeds and returns a new token.
  const first = tokenService.rotateRefreshToken(token);
  assert.ok(first.refreshToken);

  // Replaying the OLD token again must fail — this is the theft-detection path.
  assert.throws(
    () => tokenService.rotateRefreshToken(token),
    /reuse detected/i
  );

  // Because reuse revokes the whole family, even the freshly-rotated token
  // from `first` should now also be rejected.
  assert.throws(
    () => tokenService.rotateRefreshToken(first.refreshToken),
    /Refresh token not recognized|reuse detected/i
  );
});
