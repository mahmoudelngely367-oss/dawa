'use strict';
/* Local dev server: serves public/ and routes /api/* to the same handlers
 * Vercel runs. Production uses Vercel static hosting + api/ functions. */
const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = Number(process.env.PORT || 4173);
const PUBLIC_DIR = path.join(__dirname, 'public');
const API = {
  '/api/stats': require('./api/stats'),
  '/api/challenge': require('./api/challenge'),
  '/api/claim': require('./api/claim'),
  '/api/report': require('./api/report'),
  '/api/donate': require('./api/donate'),
  '/api/waitlist': require('./api/waitlist'),
  '/api/admin': require('./api/admin'),
};
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };
const CSP = "default-src 'self'; script-src 'self' https://challenges.cloudflare.com; style-src 'self' 'sha256-ujphm2da8/sGIK+wC0w28+aFAB0uNUUD8qLeff9GYDs='; img-src 'self' data:; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; font-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const apiHandler = API[url.pathname];
  if (apiHandler) return apiHandler(req, res);

  let pathname = decodeURIComponent(url.pathname);
  if (pathname === '/') pathname = '/index.html';
  if (pathname === '/admin') pathname = '/admin.html';
  const filePath = path.join(PUBLIC_DIR, pathname);
  if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    return res.end('مش موجود');
  }
  res.writeHead(200, {
    'content-type': TYPES[path.extname(filePath)] || 'application/octet-stream',
    'content-security-policy': CSP,
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
    'cache-control': 'no-cache',
  });
  fs.createReadStream(filePath).pipe(res);
});

server.listen(PORT, () => {
  console.log(`instinct-invites local: http://localhost:${PORT}`);
});
