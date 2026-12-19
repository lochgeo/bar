import { promises as fs } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { extname, resolve, sep } from 'node:path';
import { HttpError } from './http.ts';

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

function contentTypeFor(filePath: string): string {
  return MIME_TYPES[extname(filePath).toLowerCase()] ?? 'application/octet-stream';
}

async function isFile(filePath: string): Promise<boolean> {
  try {
    const stats = await fs.stat(filePath);
    return stats.isFile();
  } catch {
    return false;
  }
}

async function sendFile(
  req: IncomingMessage,
  res: ServerResponse,
  filePath: string,
  relativePath: string,
): Promise<void> {
  const body = await fs.readFile(filePath);
  const immutable = relativePath.startsWith('assets/');
  res.statusCode = 200;
  res.setHeader('Content-Type', contentTypeFor(filePath));
  res.setHeader(
    'Cache-Control',
    immutable ? 'public, max-age=31536000, immutable' : 'no-cache',
  );
  res.setHeader('Content-Length', String(body.byteLength));
  if (req.method === 'HEAD') {
    res.end();
  } else {
    res.end(body);
  }
}

export async function serveStatic(
  req: IncomingMessage,
  res: ServerResponse,
  pathname: string,
  webDir: string | undefined,
): Promise<void> {
  const method = req.method ?? 'GET';
  if (method !== 'GET' && method !== 'HEAD') {
    throw new HttpError(405, 'method_not_allowed', 'Method not allowed.', {
      headers: { Allow: 'GET, HEAD' },
    });
  }

  if (!webDir) {
    throw new HttpError(404, 'not_built', 'The frontend has not been built. Run npm run build.');
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    throw new HttpError(400, 'bad_request', 'Invalid URL.');
  }

  if (decoded.includes('\0') || decoded.includes('\\')) {
    throw new HttpError(404, 'not_found', 'Not found.');
  }

  const root = resolve(webDir);
  const relativeRequest = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  const candidate = resolve(root, relativeRequest);
  if (candidate !== root && !candidate.startsWith(`${root}${sep}`)) {
    throw new HttpError(404, 'not_found', 'Not found.');
  }

  const indexPath = resolve(root, 'index.html');
  if (!(await isFile(indexPath))) {
    throw new HttpError(404, 'not_built', 'The frontend has not been built. Run npm run build.');
  }

  if (candidate !== root && (await isFile(candidate))) {
    await sendFile(req, res, candidate, relativeRequest.replace(/\\/g, '/'));
    return;
  }

  // Client-side routes such as /s/<id> fall back to the app shell. A missing
  // hashed asset or other file gets a real 404 instead of HTML.
  const lastSegment = decoded.split('/').pop() ?? '';
  const looksLikeAsset = decoded.startsWith('/assets/') || lastSegment.includes('.');
  if (!looksLikeAsset) {
    await sendFile(req, res, indexPath, 'index.html');
    return;
  }

  throw new HttpError(404, 'not_found', 'Not found.');
}
