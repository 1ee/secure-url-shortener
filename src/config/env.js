// Fail fast at boot if required secrets are missing or weak.
// This prevents ever running in production with a default/empty JWT secret.
require('dotenv').config();

const required = ['JWT_ACCESS_SECRET', 'JWT_REFRESH_SECRET'];

for (const key of required) {
  const value = process.env[key];
  if (!value || value.length < 32) {
    throw new Error(
      `Config error: ${key} is missing or too short (min 32 chars). ` +
      `Generate one with: node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"`
    );
  }
}

module.exports = {
  nodeEnv: process.env.NODE_ENV || 'development',
  port: parseInt(process.env.PORT, 10) || 3000,
  baseUrl: process.env.BASE_URL || 'http://localhost:3000',
  jwt: {
    accessSecret: process.env.JWT_ACCESS_SECRET,
    refreshSecret: process.env.JWT_REFRESH_SECRET,
    accessTtl: process.env.ACCESS_TOKEN_TTL || '15m',
    refreshTtl: process.env.REFRESH_TOKEN_TTL || '7d',
  },
  corsOrigins: (process.env.CORS_ORIGINS || '').split(',').filter(Boolean),
};
