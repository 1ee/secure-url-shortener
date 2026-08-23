const rateLimit = require('express-rate-limit');

// General API traffic.
const apiLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300,
  standardHeaders: true,
  legacyHeaders: false,
});

// Auth endpoints get a much tighter limit — this is what actually slows down
// credential stuffing / brute force, which general API limits don't stop.
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many auth attempts, try again later' },
});

module.exports = { apiLimiter, authLimiter };
