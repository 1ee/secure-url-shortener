const bcrypt = require('bcryptjs');
const { nanoid } = require('nanoid');

// Swap this module for a real DB layer (Postgres/Prisma, etc). Keeping the
// same function signatures means nothing else in the app has to change.
const users = new Map(); // id -> { id, email, passwordHash, role }
const usersByEmail = new Map(); // email -> id

const SALT_ROUNDS = 12; // 10 is the common default; 12 costs more CPU but is
                         // a safer floor against offline cracking as of 2026.

async function createUser({ email, password, role = 'user' }) {
  if (usersByEmail.has(email)) {
    throw Object.assign(new Error('Email already registered'), { status: 409 });
  }
  const passwordHash = await bcrypt.hash(password, SALT_ROUNDS);
  const user = { id: nanoid(), email, passwordHash, role };
  users.set(user.id, user);
  usersByEmail.set(email, user.id);
  return { id: user.id, email: user.email, role: user.role };
}

async function verifyPassword(email, password) {
  const id = usersByEmail.get(email);
  if (!id) return null; // caller should give a generic "invalid credentials" error either way
  const user = users.get(id);
  const ok = await bcrypt.compare(password, user.passwordHash);
  return ok ? { id: user.id, email: user.email, role: user.role } : null;
}

function findById(id) {
  const user = users.get(id);
  if (!user) return null;
  return { id: user.id, email: user.email, role: user.role };
}

module.exports = { createUser, verifyPassword, findById };
