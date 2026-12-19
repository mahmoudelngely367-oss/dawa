'use strict';
const { createService, ApiError, MaintenanceError } = require('./core');
const { getStore } = require('./store');
const { randomId, signValue, verifySignedValue } = require('./crypto-util');

let cachedService = null;
function getService() {
  if (cachedService) return cachedService;
  const onVercel = Boolean(process.env.VERCEL);
  const isProd = process.env.NODE_ENV === 'production' || process.env.VERCEL_ENV === 'production';
  let secret = process.env.APP_SECRET || '';
  if (!secret || secret.length < 32) {
    if (onVercel || isProd) throw new MaintenanceError('APP_SECRET missing or shorter than 32 chars');
    console.warn('[instinct-invites] APP_SECRET not set: using a local-dev secret. Never do this in production.');
    secret = 'local-dev-only-secret-change-me-0123456789';
  }
  cachedService = createService({
    store: getStore(),
    secret,
    encryptionKey: process.env.INVITE_ENCRYPTION_KEY || '',
    adminToken: process.env.ADMIN_TOKEN || '',
    turnstileSecret: process.env.TURNSTILE_SECRET_KEY || '',
    turnstileSiteKey: process.env.TURNSTILE_SITE_KEY || '',
    resendApiKey: process.env.RESEND_API_KEY || '',
    emailFrom: process.env.EMAIL_FROM || '',
    siteUrl: process.env.SITE_URL || '',
    powDifficulty: process.env.POW_DIFFICULTY ? Number(process.env.POW_DIFFICULTY) : undefined,
  });
  return cachedService;
}

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie || '';
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

function readBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        reject(new ApiError(413, 'too_large', 'الطلب كبير زيادة.'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try { resolve(JSON.parse(raw)); } catch (_) {
        reject(new ApiError(400, 'bad_json', 'طلب غير صالح.'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, body, extraHeaders = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(payload);
}

/**
 * action: 'stats' | 'challenge' | 'claim' | 'report' | 'donate' | 'waitlist' | 'admin'
 */
function createHandler(action) {
  const handler = async (req, res) => {
    try {
      const isPost = action !== 'stats';
      if (isPost && req.method !== 'POST') return sendJson(res, 405, { ok: false, code: 'method', message: 'غير مسموح.' });
      if (!isPost && req.method !== 'GET') return sendJson(res, 405, { ok: false, code: 'method', message: 'غير مسموح.' });

      // CSRF / origin defence for state-changing calls.
      if (isPost) {
        if (req.headers['x-requested-with'] !== 'fetch') {
          return sendJson(res, 403, { ok: false, code: 'csrf', message: 'طلب غير صالح.' });
        }
        const origin = req.headers.origin;
        if (origin) {
          let originHost = null;
          try { originHost = new URL(origin).host; } catch (_) {}
          if (!originHost || originHost !== req.headers.host) {
            return sendJson(res, 403, { ok: false, code: 'csrf', message: 'طلب غير صالح.' });
          }
        }
      }

      const service = getService();
      const secret = process.env.APP_SECRET && process.env.APP_SECRET.length >= 32
        ? process.env.APP_SECRET
        : 'local-dev-only-secret-change-me-0123456789';

      const cookies = parseCookies(req);
      let visitorId = verifySignedValue(secret, cookies.visitor);
      const headers = {};
      if (!visitorId) {
        visitorId = randomId(18);
        const secure = req.headers['x-forwarded-proto'] === 'https' || Boolean(process.env.VERCEL);
        headers['set-cookie'] = [
          `visitor=${encodeURIComponent(signValue(secret, visitorId))}`,
          'HttpOnly', 'SameSite=Lax', 'Path=/', `Max-Age=${180 * 24 * 3600}`,
          secure ? 'Secure' : '',
        ].filter(Boolean).join('; ');
      }

      const auth = req.headers.authorization || '';
      const ctx = {
        visitorId,
        ip: clientIp(req),
        ua: req.headers['user-agent'] || '',
        adminTokenProvided: auth.startsWith('Bearer ') ? auth.slice(7) : '',
      };

      const body = isPost ? await readBody(req, action === 'admin' ? 32768 : 16384) : {};
      const result = await service[action](ctx, body);
      return sendJson(res, result.status || 200, result.body, headers);
    } catch (err) {
      if (err instanceof MaintenanceError) {
        console.error('[instinct-invites] maintenance:', err.message);
        return sendJson(res, 503, { ok: false, code: 'maintenance', message: 'الموقع في صيانة قصيرة دلوقتي. ارجع بعد شوية، ودعوتك مش هتضيع.' });
      }
      if (err instanceof ApiError) {
        return sendJson(res, err.status, { ok: false, code: err.code, message: err.message });
      }
      console.error('[instinct-invites] error:', err);
      return sendJson(res, 500, { ok: false, code: 'server_error', message: 'حصلت مشكلة عندنا. جرّب تاني بعد شوية.' });
    }
  };
  handler.config = { api: { bodyParser: false } };
  return handler;
}

module.exports = { createHandler };
