const { nanoid } = require('nanoid');

const urls = new Map(); // code -> { code, targetUrl, ownerId, createdAt, clicks }

function createShortUrl({ targetUrl, ownerId }) {
  const code = nanoid(7);
  const record = { code, targetUrl, ownerId, createdAt: Date.now(), clicks: 0 };
  urls.set(code, record);
  return record;
}

function getByCode(code) {
  return urls.get(code) || null;
}

function listByOwner(ownerId) {
  return [...urls.values()].filter((u) => u.ownerId === ownerId);
}

function listAll() {
  return [...urls.values()];
}

function deleteByCode(code, requesterId, requesterRole) {
  const record = urls.get(code);
  if (!record) return false;
  // Owner or admin only — enforced here AND at the route/RBAC layer
  // (defense in depth: don't rely on a single checkpoint).
  if (record.ownerId !== requesterId && requesterRole !== 'admin') {
    throw Object.assign(new Error('Forbidden'), { status: 403 });
  }
  urls.delete(code);
  return true;
}

function registerClick(code) {
  const record = urls.get(code);
  if (record) record.clicks += 1;
}

module.exports = { createShortUrl, getByCode, listByOwner, listAll, deleteByCode, registerClick };
