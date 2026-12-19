'use strict';
const crypto = require('crypto');

function sha256Hex(input) {
  return crypto.createHash('sha256').update(String(input)).digest('hex');
}
function hmacHex(secret, input) {
  return crypto.createHmac('sha256', secret).update(String(input)).digest('hex');
}
function randomId(bytes = 16) {
  return crypto.randomBytes(bytes).toString('base64url');
}
function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
function leadingZeroBits(buf) {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) { bits += 8; continue; }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}
function powOk(prefix, nonce, difficulty) {
  const digest = crypto.createHash('sha256').update(`${prefix}:${nonce}`).digest();
  return leadingZeroBits(digest) >= difficulty;
}
function solvePow(prefix, difficulty) {
  let nonce = 0;
  while (!powOk(prefix, nonce, difficulty)) nonce += 1;
  return nonce;
}
function deriveKey(secret, explicitKey) {
  if (explicitKey) {
    // Accept base64/base64url 32-byte key, or any long passphrase (hashed).
    try {
      const raw = Buffer.from(explicitKey, 'base64');
      if (raw.length === 32) return raw;
    } catch (_) { /* fall through */ }
    return crypto.createHash('sha256').update(`invite-encryption:${explicitKey}`).digest();
  }
  return crypto.createHash('sha256').update(`invite-encryption:${secret}`).digest();
}
function encryptText(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [iv, tag, data].map((b) => b.toString('base64url')).join('.');
}
function decryptText(key, encoded) {
  const [ivB, tagB, dataB] = String(encoded).split('.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivB, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagB, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(dataB, 'base64url')), decipher.final()]).toString('utf8');
}
function signValue(secret, value) {
  return `${value}.${hmacHex(secret, `cookie:${value}`)}`;
}
function verifySignedValue(secret, signed) {
  if (!signed || typeof signed !== 'string') return null;
  const idx = signed.lastIndexOf('.');
  if (idx <= 0) return null;
  const value = signed.slice(0, idx);
  const sig = signed.slice(idx + 1);
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(value)) return null;
  return timingSafeEqualStr(sig, hmacHex(secret, `cookie:${value}`)) ? value : null;
}
function signPayload(secret, payloadObj) {
  const body = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  return `${body}.${hmacHex(secret, `form:${body}`)}`;
}
function verifyPayload(secret, token) {
  if (!token || typeof token !== 'string') return null;
  const idx = token.lastIndexOf('.');
  if (idx <= 0) return null;
  const body = token.slice(0, idx);
  const sig = token.slice(idx + 1);
  if (!timingSafeEqualStr(sig, hmacHex(secret, `form:${body}`))) return null;
  try { return JSON.parse(Buffer.from(body, 'base64url').toString('utf8')); } catch (_) { return null; }
}

module.exports = {
  sha256Hex, hmacHex, randomId, timingSafeEqualStr, leadingZeroBits,
  powOk, solvePow, deriveKey, encryptText, decryptText,
  signValue, verifySignedValue, signPayload, verifyPayload,
};
