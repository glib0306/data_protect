/**
 * Minimal, dependency-free HTTP layer for the local REST API (SRS §17).
 *
 * Security controls (§17.2, §20.4):
 *  - binds to 127.0.0.1 unless LAN mode is configured with a client allow-list
 *  - Host header allow-list (blocks DNS-rebinding attacks from web pages)
 *  - bearer-token sessions only (no cookies → no ambient credentials → no CSRF);
 *    non-GET requests must be application/json (or application/octet-stream on
 *    the few upload routes), which browsers cannot send cross-origin without a
 *    CORS preflight that this server never approves; Origin must match Host
 *  - request body size limit, per-client rate limiting, stricter on login
 *  - errors never include stack traces or secrets
 */
import * as fs from 'fs';
import * as http from 'http';
import * as path from 'path';
import { DplsError } from '../core/errors';
import { AuthError } from '../mgmt/auth';

export interface Req {
  method: string;
  path: string;
  params: Record<string, string>;
  query: URLSearchParams;
  body: any;
  token?: string;
  remote: string;
  /** Raw upload routes only: the request stream, not yet read. */
  stream?: http.IncomingMessage;
}

export type Res = { status?: number; json?: unknown; text?: string | Buffer; contentType?: string; filename?: string } | unknown;
type Handler = (req: Req) => Promise<Res> | Res;

export class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

interface Route {
  method: string;
  re: RegExp;
  keys: string[];
  handler: Handler;
  raw?: boolean;
}

export class Router {
  private routes: Route[] = [];

  on(method: string, pattern: string, handler: Handler): this {
    const keys: string[] = [];
    const re = new RegExp('^' + pattern.replace(/:([a-zA-Z]+)/g, (_, k) => (keys.push(k), '([^/]+)')) + '/?$');
    this.routes.push({ method, re, keys, handler });
    return this;
  }

  /** A route whose body is a binary stream (application/octet-stream); the handler must consume req.stream. */
  onRaw(method: string, pattern: string, handler: Handler): this {
    this.on(method, pattern, handler);
    this.routes[this.routes.length - 1].raw = true;
    return this;
  }

  match(method: string, path: string): { handler: Handler; params: Record<string, string>; raw: boolean } | 'method' | null {
    let pathMatched = false;
    for (const r of this.routes) {
      const m = r.re.exec(path);
      if (!m) continue;
      pathMatched = true;
      if (r.method !== method) continue;
      const params: Record<string, string> = {};
      try {
        r.keys.forEach((k, i) => (params[k] = decodeURIComponent(m[i + 1])));
      } catch {
        return null; // malformed percent-encoding: treat as not found (security review finding 3)
      }
      return { handler: r.handler, params, raw: !!r.raw };
    }
    return pathMatched ? 'method' : null;
  }
}

export interface ServerOptions {
  host?: string; // default 127.0.0.1
  port?: number; // default 7443
  allowedClients?: string[]; // LAN mode: exact client IPs allowed besides loopback
  allowedHosts?: string[]; // extra Host header values accepted
  maxBodyBytes?: number; // default 1 MiB
  staticDir?: string; // Management Studio UI files, served at /
  rateLimitPerMinute?: number; // default 600
  loginRatePerMinute?: number; // default 10
}

class RateLimiter {
  private hits = new Map<string, { count: number; reset: number }>();
  constructor(private readonly perMinute: number) {}
  allow(key: string): boolean {
    const now = Date.now();
    const h = this.hits.get(key);
    if (!h || h.reset < now) {
      this.hits.set(key, { count: 1, reset: now + 60_000 });
      if (this.hits.size > 10_000) for (const [k, v] of this.hits) if (v.reset < now) this.hits.delete(k);
      return true;
    }
    return ++h.count <= this.perMinute;
  }
}

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

export function createServer(router: Router, opts: ServerOptions = {}): http.Server {
  const host = opts.host ?? '127.0.0.1';
  const port = opts.port ?? 7443;
  const maxBody = opts.maxBodyBytes ?? 1024 * 1024;
  const general = new RateLimiter(opts.rateLimitPerMinute ?? 600);
  const login = new RateLimiter(opts.loginRatePerMinute ?? 10);
  const allowedClients = new Set([...LOOPBACK, ...(opts.allowedClients ?? [])]);
  let allowedHosts: Set<string> | null = null;
  const hostAllowed = (h: string | undefined): boolean => {
    if (!allowedHosts) {
      const addr = server.address();
      const p = addr && typeof addr === 'object' ? addr.port : port;
      allowedHosts = new Set([`127.0.0.1:${p}`, `localhost:${p}`, `[::1]:${p}`, `${host}:${p}`, ...(opts.allowedHosts ?? [])]);
    }
    return !!h && allowedHosts.has(h);
  };

  const send = (res: http.ServerResponse, status: number, body: string | Buffer, type = 'application/json; charset=utf-8', extra: Record<string, string> = {}) => {
    res.writeHead(status, {
      'Content-Type': type,
      'Content-Length': Buffer.byteLength(body),
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
      'Referrer-Policy': 'no-referrer',
      ...extra,
    });
    res.end(body);
  };
  const error = (res: http.ServerResponse, status: number, message: string, code?: string) => send(res, status, JSON.stringify({ error: { message, ...(code ? { code } : {}) } }));

  const server = http.createServer((req, res) => {
    // Nothing a client sends may take the process down: any synchronous throw becomes a 400.
    try {
      handleRequest(req, res);
    } catch {
      if (!res.headersSent) error(res, 400, 'bad request');
      else res.destroy();
    }
  });
  const handleRequest = (req: http.IncomingMessage, res: http.ServerResponse): void => {
    const remote = req.socket.remoteAddress ?? '';
    if (!allowedClients.has(remote)) return error(res, 403, 'client not allowed');
    if (!hostAllowed(req.headers.host)) return error(res, 421, 'unexpected Host header');
    if (!general.allow(remote)) return error(res, 429, 'rate limit exceeded');
    const method = req.method ?? 'GET';
    // Browsers send Origin on same-origin POSTs; anything else is a cross-site request and refused.
    if (req.headers.origin && req.headers.origin !== `http://${req.headers.host}`) return error(res, 403, 'cross-origin requests are not accepted');
    const url = new URL(req.url ?? '/', 'http://localhost');
    if (opts.staticDir && method === 'GET' && !url.pathname.startsWith('/api/')) return serveStatic(res, opts.staticDir, url.pathname);
    const m = router.match(method, url.pathname);
    if (m === null) return error(res, 404, 'not found');
    if (m === 'method') return error(res, 405, 'method not allowed');
    const ctype = req.headers['content-type'] ?? '';
    if (m.raw) {
      if (!ctype.startsWith('application/octet-stream')) return error(res, 415, 'upload body must be application/octet-stream');
      const auth = req.headers.authorization;
      const token = auth && auth.startsWith('Bearer ') ? auth.slice(7).trim() : undefined;
      Promise.resolve()
        .then(() => m.handler({ method, path: url.pathname, params: m.params, query: url.searchParams, body: {}, token, remote, stream: req }))
        .then((out) => send(res, 200, JSON.stringify(out ?? { ok: true })))
        .catch((e) => {
          req.resume(); // drain whatever the handler did not read
          if (e instanceof AuthError || e instanceof HttpError) return error(res, e.status, e.message);
          return error(res, 400, (e as Error).message);
        });
      return;
    }
    if (method !== 'GET' && method !== 'HEAD' && !ctype.startsWith('application/json')) return error(res, 415, 'request body must be application/json');
    if (url.pathname.endsWith('/auth/login') && !login.allow(remote)) return error(res, 429, 'too many login attempts');

    const chunks: Buffer[] = [];
    let size = 0;
    let aborted = false;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > maxBody && !aborted) {
        aborted = true;
        error(res, 413, 'request body too large');
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', async () => {
      if (aborted) return;
      let body: any = undefined;
      if (size > 0) {
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          return error(res, 400, 'malformed JSON');
        }
      }
      const auth = req.headers.authorization;
      const token = auth && auth.startsWith('Bearer ') ? auth.slice(7).trim() : undefined;
      try {
        const out = (await m.handler({ method, path: url.pathname, params: m.params, query: url.searchParams, body: body ?? {}, token, remote })) as any;
        if (out && typeof out === 'object' && ('text' in out || 'json' in out)) {
          const extra: Record<string, string> = out.filename ? { 'Content-Disposition': `attachment; filename="${String(out.filename).replace(/[^\w.-]/g, '_')}"` } : {};
          if ('text' in out) return send(res, out.status ?? 200, out.text, out.contentType ?? 'text/plain; charset=utf-8', extra);
          return send(res, out.status ?? 200, JSON.stringify(out.json), 'application/json; charset=utf-8', extra);
        }
        send(res, 200, JSON.stringify(out ?? { ok: true }));
      } catch (e) {
        if (e instanceof AuthError) return error(res, e.status, e.message);
        if (e instanceof HttpError) return error(res, e.status, e.message);
        if (e instanceof DplsError) return error(res, 400, e.message, e.code);
        const err = e as Error & { code?: string };
        if (err.code && String(err.code).startsWith('SQLITE_CONSTRAINT')) return error(res, 409, err.message.replace(/^.*?: /, ''));
        if (err instanceof TypeError || err instanceof RangeError || err instanceof ReferenceError) {
          console.error('internal error', err); // logged locally, never returned
          return error(res, 500, 'internal error');
        }
        return error(res, 400, err.message);
      }
    });
  };
  return server;
}

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json; charset=utf-8', '.woff2': 'font/woff2',
};
const UI_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/** Serve the bundled UI (OFF-016: everything local). Unknown paths fall back to index.html for client-side routing. */
function serveStatic(res: http.ServerResponse, root: string, pathname: string): void {
  const base = path.resolve(root);
  let rel: string;
  try {
    rel = decodeURIComponent(pathname);
  } catch {
    rel = '/';
  }
  let file = path.resolve(base, '.' + (rel === '/' ? '/index.html' : rel));
  if (file !== base && !file.startsWith(base + path.sep)) file = path.join(base, 'index.html');
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) file = path.join(base, 'index.html');
  const body = fs.readFileSync(file);
  res.writeHead(200, {
    'Content-Type': MIME[path.extname(file).toLowerCase()] ?? 'application/octet-stream',
    'Content-Length': body.length,
    'Cache-Control': 'no-cache',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': UI_CSP,
  });
  res.end(body);
}
