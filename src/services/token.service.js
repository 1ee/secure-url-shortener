const jwt = require('jsonwebtoken');
const { nanoid } = require('nanoid');
const config = require('../config/env');
const { auditLog } = require('./audit.service');

// --- In-memory refresh token store -----------------------------------------
// Keyed by tokenId (jti). Swap this for Redis/DB in production — it MUST be
// shared across instances if you run more than one process, or rotation and
// reuse detection will silently break under load balancing.
//
// Each entry: { userId, familyId, revoked, createdAt }
const refreshStore = new Map();

function signAccessToken(user) {
  return jwt.sign(
    { sub: user.id, role: user.role },
    config.jwt.accessSecret,
    { expiresIn: config.jwt.accessTtl }
  );
}

// "Family" groups all refresh tokens descended from one login. If a token
// from a family is reused after rotation, we revoke the whole family — that
// reuse is the signature of a stolen refresh token being replayed.
function issueRefreshToken(user, familyId = nanoid()) {
  const tokenId = nanoid();
  refreshStore.set(tokenId, {
    userId: user.id,
    familyId,
    revoked: false,
    createdAt: Date.now(),
  });

  const token = jwt.sign(
    { sub: user.id, jti: tokenId, fam: familyId },
    config.jwt.refreshSecret,
    { expiresIn: config.jwt.refreshTtl }
  );

  return { token, tokenId, familyId };
}

function verifyAccessToken(token) {
  return jwt.verify(token, config.jwt.accessSecret);
}

function revokeFamily(familyId) {
  for (const [id, record] of refreshStore.entries()) {
    if (record.familyId === familyId) record.revoked = true;
  }
}

// Rotates a refresh token: validates it, detects reuse of an already-rotated
// token (and revokes the whole family if so), then issues a fresh pair.
function rotateRefreshToken(oldToken, { ip } = {}) {
  let payload;
  try {
    payload = jwt.verify(oldToken, config.jwt.refreshSecret);
  } catch {
    throw Object.assign(new Error('Invalid refresh token'), { status: 401 });
  }

  const record = refreshStore.get(payload.jti);

  if (!record) {
    // Unknown token id — either fabricated or from a store that was reset.
    throw Object.assign(new Error('Refresh token not recognized'), { status: 401 });
  }

  if (record.revoked) {
    // This token was already rotated out and is being replayed — likely theft.
    // Nuke the entire family so the legitimate session is also forced to
    // re-authenticate. This is a deliberate security/UX tradeoff.
    revokeFamily(record.familyId);
    auditLog('auth.refresh.reuse_detected', { userId: record.userId, ip, meta: { familyId: record.familyId } });
    throw Object.assign(new Error('Refresh token reuse detected — session revoked'), { status: 401 });
  }

  // Mark old token consumed, issue a new one in the same family.
  record.revoked = true;

  const { token, tokenId } = issueRefreshToken({ id: record.userId }, record.familyId);
  auditLog('auth.refresh.rotated', { userId: record.userId, ip, meta: { oldTokenId: payload.jti, newTokenId: tokenId } });

  return { refreshToken: token, userId: record.userId };
}

function revokeToken(tokenId) {
  const record = refreshStore.get(tokenId);
  if (record) record.revoked = true;
}

module.exports = {
  signAccessToken,
  issueRefreshToken,
  verifyAccessToken,
  rotateRefreshToken,
  revokeToken,
  revokeFamily,
  _store: refreshStore, // exported for tests only
};
