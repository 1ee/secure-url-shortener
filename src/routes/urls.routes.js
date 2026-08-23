const express = require('express');
const { z } = require('zod');
const { requireAuth } = require('../middleware/auth');
const { requireRole } = require('../middleware/rbac');
const { validate } = require('../middleware/validate');
const urlController = require('../controllers/url.controller');

const router = express.Router();

const createSchema = z.object({
  body: z.object({
    targetUrl: z.string().url().max(2048),
  }),
  query: z.object({}).optional(),
  params: z.object({}).optional(),
});

const codeParamSchema = z.object({
  body: z.object({}).optional(),
  query: z.object({}).optional(),
  params: z.object({
    code: z.string().min(1).max(32),
  }),
});

// Authenticated resource endpoints
router.post('/', requireAuth, validate(createSchema), urlController.create);
router.get('/', requireAuth, urlController.listMine);

// Admin-only — placed before '/:code'-style routes as a matter of habit
// (no literal/dynamic collision exists yet here, but it avoids the class of
// bug where a future GET '/:code' would shadow this).
router.get('/admin/all', requireAuth, requireRole('admin'), urlController.listAll);

router.delete('/:code', requireAuth, validate(codeParamSchema), urlController.remove);

module.exports = router;
