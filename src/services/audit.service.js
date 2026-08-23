const logger = require('../utils/logger');

// Security-relevant events go through here rather than console.log scattered
// through the codebase. In production, point this at a write-once/append-only
// sink (e.g. a separate log group) so audit records can't be tampered with by
// someone who compromises the app process.
function auditLog(event, { userId = null, ip = null, meta = {} } = {}) {
  logger.info('AUDIT', {
    audit: true,
    event,       // e.g. 'auth.login.success', 'auth.login.failure', 'url.create'
    userId,
    ip,
    meta,
    ts: new Date().toISOString(),
  });
}

module.exports = { auditLog };
