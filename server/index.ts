import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { createBarApp } from './app.ts';
import { loadServerConfig } from './config.ts';
import { openStore } from './store.ts';

function main(): void {
  let config;
  try {
    config = loadServerConfig(process.env);
  } catch (error) {
    console.error(`BAR failed to start: ${error instanceof Error ? error.message : 'invalid configuration'}`);
    process.exit(1);
    return;
  }

  const store = openStore(config.dbPath);
  const app = createBarApp({
    store,
    pepper: config.pepper.key,
    webDir: config.webDir,
    trustProxy: config.trustProxy,
    hsts: config.hsts,
    rateLimit: config.rateLimitEnabled,
    cleanupIntervalMs: config.cleanupIntervalMs,
    logger: console,
  });

  const server = createServer({ maxHeaderSize: 16 * 1024 }, app.handler);
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  server.on('error', (error) => {
    console.error(`BAR server error: ${error.message}`);
    app.close();
    store.close();
    process.exitCode = 1;
  });

  server.listen(config.port, config.host, () => {
    const displayHost = config.host === '0.0.0.0' || config.host === '::' ? 'localhost' : config.host;
    console.log(`BAR listening on http://${displayHost}:${config.port}`);
    console.log(`Database: ${config.dbPath}`);
    if (config.pepper.source === 'env') {
      console.log('Scope pepper: loaded from BAR_SCOPE_PEPPER.');
    } else if (config.pepper.source === 'file') {
      console.log(`Scope pepper: local key file ${config.pepper.filePath}`);
    } else {
      console.log('Scope pepper: ephemeral (in-memory database).');
    }
    if (!existsSync(join(config.webDir, 'index.html'))) {
      console.warn('Frontend build not found in dist/web. Run "npm run build" before serving the UI.');
    }
  });

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    console.log(`Shutting down (${signal})...`);
    const forceExit = setTimeout(() => process.exit(1), 5000);
    forceExit.unref();
    server.close(() => {
      app.close();
      store.close();
      process.exit(0);
    });
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main();
