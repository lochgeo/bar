import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { createBarApp } from '../server/app.ts';
import { openStore } from '../server/store.ts';

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanups.length > 0) {
    await cleanups.pop()?.();
  }
});

async function startStaticServer(webDir: string): Promise<string> {
  const store = openStore(':memory:');
  const app = createBarApp({
    store,
    pepper: new Uint8Array(32).fill(7),
    webDir,
    rateLimit: false,
    cleanupIntervalMs: 0,
    logger: { error: () => undefined },
  });
  const server: Server = createServer(app.handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;

  cleanups.push(async () => {
    app.close();
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
      server.closeAllConnections();
    });
    store.close();
  });
  return `http://127.0.0.1:${port}`;
}

function makeWebDir(): string {
  const dir = mkdtempSync(join(tmpdir(), 'bar-static-test-'));
  cleanups.push(async () => {
    rmSync(dir, { recursive: true, force: true });
  });
  mkdirSync(join(dir, 'assets'), { recursive: true });
  writeFileSync(
    join(dir, 'index.html'),
    '<!doctype html><html><body><div id="root"></div><script type="module" src="/assets/app-abc123.js"></script></body></html>',
  );
  writeFileSync(join(dir, 'assets', 'app-abc123.js'), 'console.log("app");');
  writeFileSync(join(dir, 'assets', 'app-abc123.css'), 'body{color:red}');
  writeFileSync(join(dir, 'favicon.svg'), '<svg xmlns="http://www.w3.org/2000/svg"/>');
  return dir;
}

describe('static frontend serving', () => {
  it('serves the app shell, hashed assets and SPA routes with correct headers', async () => {
    const webDir = makeWebDir();
    const baseUrl = await startStaticServer(webDir);

    const root = await fetch(`${baseUrl}/`);
    expect(root.status).toBe(200);
    expect(root.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(root.headers.get('cache-control')).toBe('no-cache');
    expect(root.headers.get('content-security-policy')).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(root.headers.get('referrer-policy')).toBe('no-referrer');
    expect(root.headers.get('x-frame-options')).toBe('DENY');
    expect(await root.text()).toContain('<div id="root"></div>');

    const script = await fetch(`${baseUrl}/assets/app-abc123.js`);
    expect(script.status).toBe(200);
    expect(script.headers.get('content-type')).toBe('text/javascript; charset=utf-8');
    expect(script.headers.get('cache-control')).toBe('public, max-age=31536000, immutable');
    expect(await script.text()).toBe('console.log("app");');

    const css = await fetch(`${baseUrl}/assets/app-abc123.css`);
    expect(css.status).toBe(200);
    expect(css.headers.get('content-type')).toBe('text/css; charset=utf-8');

    const favicon = await fetch(`${baseUrl}/favicon.svg`);
    expect(favicon.status).toBe(200);
    expect(favicon.headers.get('content-type')).toBe('image/svg+xml');

    // Client-side reveal route falls back to the app shell.
    const spa = await fetch(`${baseUrl}/s/aaaaaaaaaaaaaaaaaaaaaa`);
    expect(spa.status).toBe(200);
    expect(spa.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(await spa.text()).toContain('<div id="root"></div>');

    // HEAD requests return headers without a body.
    const head = await fetch(`${baseUrl}/assets/app-abc123.js`, { method: 'HEAD' });
    expect(head.status).toBe(200);
    expect(head.headers.get('content-type')).toBe('text/javascript; charset=utf-8');
    expect(await head.text()).toBe('');
  });

  it('returns real 404s for missing assets, traversal attempts and unsupported methods', async () => {
    const webDir = makeWebDir();
    const baseUrl = await startStaticServer(webDir);

    const missingAsset = await fetch(`${baseUrl}/assets/missing.js`);
    expect(missingAsset.status).toBe(404);
    expect(missingAsset.headers.get('content-type')).toBe('application/json; charset=utf-8');
    expect(missingAsset.headers.get('cache-control')).toBe('no-store');
    expect((await missingAsset.json()).error.code).toBe('not_found');

    const missingFile = await fetch(`${baseUrl}/robots.txt`);
    expect(missingFile.status).toBe(404);

    const traversal = await fetch(`${baseUrl}/assets/%2e%2e/%2e%2e/package.json`);
    expect([400, 404]).toContain(traversal.status);
    expect(await traversal.text()).not.toContain('"name": "bar"');

    const encodedBackslash = await fetch(`${baseUrl}/..%5cpackage.json`);
    expect(encodedBackslash.status).toBe(404);

    const post = await fetch(`${baseUrl}/`, { method: 'POST' });
    expect(post.status).toBe(405);
    expect(post.headers.get('allow')).toBe('GET, HEAD');
    expect((await post.json()).error.code).toBe('method_not_allowed');
  });

  it('returns a helpful not_built error when no frontend has been built', async () => {
    const baseUrl = await startStaticServerWithoutBuild();
    const response = await fetch(`${baseUrl}/`);
    expect(response.status).toBe(404);
    expect((await response.json()).error.code).toBe('not_built');
  });
});

async function startStaticServerWithoutBuild(): Promise<string> {
  const store = openStore(':memory:');
  const app = createBarApp({
    store,
    pepper: new Uint8Array(32).fill(7),
    rateLimit: false,
    cleanupIntervalMs: 0,
    logger: { error: () => undefined },
  });
  const server = createServer(app.handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  cleanups.push(async () => {
    app.close();
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
      server.closeAllConnections();
    });
    store.close();
  });
  return `http://127.0.0.1:${port}`;
}
