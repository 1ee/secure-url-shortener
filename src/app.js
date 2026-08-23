const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');

const config = require('./config/env');
const { apiLimiter } = require('./middleware/rateLimit');
const { errorHandler } = require('./middleware/errorHandler');
const authRoutes = require('./routes/auth.routes');
const urlRoutes = require('./routes/urls.routes');
const urlController = require('./controllers/url.controller');

const app = express();

// Security headers (CSP, no-sniff, frameguard, HSTS in prod, etc.)
app.use(helmet());

// Locked-down CORS — only origins explicitly listed in CORS_ORIGINS, and
// credentials enabled so the httpOnly refresh cookie can round-trip.
app.use(cors({
  origin: (origin, callback) => {
    if (!origin || config.corsOrigins.includes(origin)) {
      return callback(null, true);
    }
    callback(new Error('Not allowed by CORS'));
  },
  credentials: true,
}));

app.use(express.json({ limit: '10kb' })); // small limit — this API doesn't need large bodies
app.use(cookieParser());
app.use(apiLimiter);

app.get('/health', (req, res) => res.json({ status: 'ok' }));

app.use('/api/auth', authRoutes);
app.use('/api/urls', urlRoutes);
app.get('/r/:code', urlController.redirect); // public redirect, no auth needed

// 404 for anything unmatched
app.use((req, res) => res.status(404).json({ error: 'Not found' }));

app.use(errorHandler);

module.exports = app;
