const userModel = require('../models/user.model');
const tokenService = require('../services/token.service');
const { auditLog } = require('../services/audit.service');

const REFRESH_COOKIE = 'refreshToken';

function refreshCookieOptions() {
  return {
    httpOnly: true,   // not readable from JS — mitigates XSS token theft
    secure: process.env.NODE_ENV === 'production', // HTTPS only in prod
    sameSite: 'strict', // mitigates CSRF
    path: '/api/auth',  // scope the cookie narrowly
  };
}

async function register(req, res, next) {
  try {
    const { email, password } = req.body;
    const user = await userModel.createUser({ email, password });
    auditLog('auth.register', { userId: user.id, ip: req.ip });
    res.status(201).json({ user });
  } catch (err) {
    next(err);
  }
}

async function login(req, res, next) {
  try {
    const { email, password } = req.body;
    const user = await userModel.verifyPassword(email, password);

    if (!user) {
      // Same message/status whether the email doesn't exist or the password
      // is wrong — don't help an attacker enumerate valid accounts.
      auditLog('auth.login.failure', { ip: req.ip, meta: { email } });
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const accessToken = tokenService.signAccessToken(user);
    const { token: refreshToken } = tokenService.issueRefreshToken(user);

    res.cookie(REFRESH_COOKIE, refreshToken, refreshCookieOptions());
    auditLog('auth.login.success', { userId: user.id, ip: req.ip });
    res.json({ accessToken, user: { id: user.id, email: user.email, role: user.role } });
  } catch (err) {
    next(err);
  }
}

async function refresh(req, res, next) {
  try {
    const oldToken = req.cookies?.[REFRESH_COOKIE];
    if (!oldToken) {
      return res.status(401).json({ error: 'No refresh token provided' });
    }

    const { refreshToken, userId } = tokenService.rotateRefreshToken(oldToken, { ip: req.ip });
    const user = userModel.findById(userId);

    const accessToken = tokenService.signAccessToken(user);
    res.cookie(REFRESH_COOKIE, refreshToken, refreshCookieOptions());
    res.json({ accessToken });
  } catch (err) {
    next(err);
  }
}

async function logout(req, res, next) {
  try {
    const token = req.cookies?.[REFRESH_COOKIE];
    if (token) {
      // Best-effort revoke; don't fail logout if the token was already invalid.
      try {
        const payload = require('jsonwebtoken').decode(token);
        if (payload?.jti) tokenService.revokeToken(payload.jti);
      } catch { /* ignore */ }
    }
    res.clearCookie(REFRESH_COOKIE, { path: '/api/auth' });
    res.status(204).send();
  } catch (err) {
    next(err);
  }
}

module.exports = { register, login, refresh, logout };
