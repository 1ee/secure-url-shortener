const urlModel = require('../models/url.model');
const config = require('../config/env');
const { auditLog } = require('../services/audit.service');

// Basic SSRF/scheme guard: only allow http/https targets, block obvious
// internal/loopback hosts. This is NOT exhaustive (DNS rebinding, redirects
// to internal IPs, etc. need a real allowlist + resolved-IP check in prod)
// but stops the naive cases.
const BLOCKED_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1']);

function isSafeTarget(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (!['http:', 'https:'].includes(parsed.protocol)) return false;
  if (BLOCKED_HOSTS.has(parsed.hostname)) return false;
  if (parsed.hostname.startsWith('169.254.')) return false; // cloud metadata range
  return true;
}

function create(req, res, next) {
  try {
    const { targetUrl } = req.body;

    if (!isSafeTarget(targetUrl)) {
      return res.status(400).json({ error: 'Target URL is not allowed' });
    }

    const record = urlModel.createShortUrl({ targetUrl, ownerId: req.user.id });
    auditLog('url.create', { userId: req.user.id, ip: req.ip, meta: { code: record.code } });

    res.status(201).json({
      code: record.code,
      shortUrl: `${config.baseUrl}/r/${record.code}`,
      targetUrl: record.targetUrl,
    });
  } catch (err) {
    next(err);
  }
}

function redirect(req, res, next) {
  try {
    const record = urlModel.getByCode(req.params.code);
    if (!record) return res.status(404).json({ error: 'Not found' });
    urlModel.registerClick(record.code);
    res.redirect(302, record.targetUrl);
  } catch (err) {
    next(err);
  }
}

function listMine(req, res, next) {
  try {
    res.json({ urls: urlModel.listByOwner(req.user.id) });
  } catch (err) {
    next(err);
  }
}

// Admin-only: see every URL across every user. Gated by requireRole('admin')
// at the route layer — this is what actually exercises the RBAC middleware,
// vs. the ownership check in deleteByCode which is a separate, model-layer check.
function listAll(req, res, next) {
  try {
    res.json({ urls: urlModel.listAll() });
  } catch (err) {
    next(err);
  }
}

function remove(req, res, next) {
  try {
    const deleted = urlModel.deleteByCode(req.params.code, req.user.id, req.user.role);
    if (!deleted) return res.status(404).json({ error: 'Not found' });
    auditLog('url.delete', { userId: req.user.id, ip: req.ip, meta: { code: req.params.code } });
    res.status(204).send();
  } catch (err) {
    next(err);
  }
}

module.exports = { create, redirect, listMine, listAll, remove };
