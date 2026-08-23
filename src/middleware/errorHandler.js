const logger = require('../utils/logger');

// eslint-disable-next-line no-unused-vars
function errorHandler(err, req, res, next) {
  const status = err.status || 500;

  // Full detail goes to logs only. Clients never see stack traces or
  // internal error messages for 5xx — that's an information-disclosure risk.
  logger.error('request_error', {
    message: err.message,
    stack: err.stack,
    status,
    path: req.path,
    method: req.method,
  });

  const clientMessage = status >= 500 ? 'Internal server error' : err.message;
  res.status(status).json({ error: clientMessage });
}

module.exports = { errorHandler };
