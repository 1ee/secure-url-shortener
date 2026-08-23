const express = require('express');
const { z } = require('zod');
const { validate } = require('../middleware/validate');
const { authLimiter } = require('../middleware/rateLimit');
const authController = require('../controllers/auth.controller');

const router = express.Router();

const registerSchema = z.object({
  body: z.object({
    email: z.string().email().max(254),
    // Length + complexity floor — tune to your threat model. Consider
    // checking against a breached-password list (e.g. HaveIBeenPwned API)
    // for a stronger real-world defense than regex complexity rules.
    password: z.string().min(12).max(128),
  }),
  query: z.object({}).optional(),
  params: z.object({}).optional(),
});

const loginSchema = z.object({
  body: z.object({
    email: z.string().email().max(254),
    password: z.string().min(1).max(128),
  }),
  query: z.object({}).optional(),
  params: z.object({}).optional(),
});

router.post('/register', authLimiter, validate(registerSchema), authController.register);
router.post('/login', authLimiter, validate(loginSchema), authController.login);
router.post('/refresh', authLimiter, authController.refresh);
router.post('/logout', authController.logout);

module.exports = router;
