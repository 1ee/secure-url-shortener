const config = require('./config/env'); // validates env vars at boot — will throw here if missing
const app = require('./app');
const logger = require('./utils/logger');

app.listen(config.port, () => {
  logger.info(`Server listening on port ${config.port} [${config.nodeEnv}]`);
});
