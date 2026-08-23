const winston = require('winston');

// Structured JSON logs — plug straight into any log aggregator (ELK, CloudWatch, etc).
const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.json()
  ),
  transports: [new winston.transports.Console()],
});

module.exports = logger;
