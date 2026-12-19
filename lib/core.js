'use strict';
const {
  hmacHex, randomId, timingSafeEqualStr, powOk, deriveKey,
  encryptText, decryptText, signPayload, verifyPayload,
} = require('./crypto-util');

const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const LINK_CAPACITY = 10;
const CLAIM_TTL_MS = 15 * MIN;
const REPLACEMENT_WINDOW_MS = DAY;
const SUCCESS_COOLDOWN_MS = 7 * DAY;
const FAILURE_COOLDOWN_MS = DAY;
const FAILURE_RETIRE_THRESHOLD = 3;
const TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;

class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
class MaintenanceError extends Error {}

function defaultState() {
  return { links: [], claims: [], waitlist: [], challenges: [], rate: [], cooldowns: [] };
}

function parseInviteLink(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 300) return null;
  let url;
  try { url = new URL(trimmed); } catch (_) { return null; }
  if (url.protocol !== 'https:') return null;
  if (url.hostname !== 'app.instinct.com') return null;
  if (url.port) return null;
  if (url.pathname !== '/invite' && url.pathname !== '/invite/') return null;
  if (url.username || url.password) return null;
  const token = url.searchParams.get('t');
  if (!token || !TOKEN_RE.test(token)) return null;
  // Normalised: every extra parameter / fragment is dropped.
  return { token, url: `https://app.instinct.com/invite?t=${token}` };
}

function sanitizeDonorName(raw) {
  if (typeof raw !== 'string') return 'فاعل خير';
  let name = raw.replace(/[\u0000-\u001f\u007f<>"'`\\]/g, ' ').replace(/\s+/g, ' ').trim();
  if (!name) return 'فاعل خير';
  if (/https?:|www\.|\.com|\.net|\.org|@/i.test(name)) return 'فاعل خير';
  // Letters (incl. Arabic), numbers, spaces, dash, underscore, dot only.
  name = name.replace(/[^\p{L}\p{N} _.\-]/gu, '').replace(/\s+/g, ' ').trim();
  if (!name) return 'فاعل خير';
  return name.slice(0, 24).trim() || 'فاعل خير';
}

function createService(opts = {}) {
  const store = opts.store;
  if (!store) throw new Error('store required');
  const secret = opts.secret;
  if (!secret || String(secret).length < 16) throw new MaintenanceError('APP_SECRET missing/short');
  const encKey = deriveKey(secret, opts.encryptionKey);
  const powDifficulty = Math.min(20, Math.max(8, opts.powDifficulty ?? 17));
  const minFormMs = opts.minFormMs ?? 800;
  const adminToken = opts.adminToken || '';
  const turnstileSecret = opts.turnstileSecret || '';
  const turnstileSiteKey = opts.turnstileSiteKey || '';
  const resendApiKey = opts.resendApiKey || '';
  const emailFrom = opts.emailFrom || '';
  const siteUrl = (opts.siteUrl || '').replace(/\/$/, '');
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const nowFn = opts.nowFn || (() => Date.now());

  const ipHashOf = (ctx) => hmacHex(secret, `ip:${ctx.ip || 'unknown'}`);
  const uaHashOf = (ctx) => hmacHex(secret, `ua:${ctx.ua || ''}`).slice(0, 32);
  const tokenHashOf = (token) => hmacHex(secret, `invite:${token}`);
  const emailHashOf = (email) => hmacHex(secret, `email:${email.toLowerCase()}`);

  function purge(state, now) {
    state.challenges = state.challenges.filter((c) => c.expiresAt > now && !c.used);
    state.rate = state.rate.filter((r) => now - r.ts < 8 * DAY);
    state.cooldowns = state.cooldowns.filter((c) => c.until > now);
    state.waitlist = state.waitlist.filter((w) => now - w.createdAt < 90 * DAY);
    for (const claim of state.claims) {
      if (claim.status === 'active' && claim.expiresAt <= now) claim.status = 'expired';
      if (claim.status === 'awaiting_replacement' && claim.replacementExpiresAt <= now) claim.status = 'expired';
    }
    state.claims = state.claims.filter((c) => now - c.createdAt < 30 * DAY || c.status === 'active');
  }

  function rateLimit(state, now, key, limit, windowMs) {
    const count = state.rate.reduce((n, r) => (r.key === key && now - r.ts < windowMs ? n + 1 : n), 0);
    if (count >= limit) {
      throw new ApiError(429, 'rate_limited', 'طلبات كتير في وقت قصير. استنى شوية وجرّب تاني.');
    }
    state.rate.push({ key, ts: now });
  }
  function rateCount(state, now, key, windowMs) {
    return state.rate.reduce((n, r) => (r.key === key && now - r.ts < windowMs ? n + 1 : n), 0);
  }

  function reservedFor(state, linkId, now) {
    return state.claims.filter((c) => c.linkId === linkId && c.status === 'active' && c.expiresAt > now).length;
  }
  function spotsFor(state, link, now) {
    if (link.status !== 'active') return 0;
    return Math.max(0, link.capacity - link.confirmed - reservedFor(state, link.id, now));
  }
  function availableSpots(state, now) {
    return state.links.reduce((n, l) => n + spotsFor(state, l, now), 0);
  }
  function publicStats(state, now) {
    const helped = state.links.reduce((n, l) => n + l.confirmed, 0);
    const activeLinks = state.links.filter((l) => spotsFor(state, l, now) > 0).length;
    const byDonor = new Map();
    for (const link of state.links) {
      const key = `${link.donorVisitorId}|${link.donorName}`;
      const row = byDonor.get(key) || { name: link.donorName, helped: 0, donatedSpots: 0 };
      row.helped += link.confirmed;
      row.donatedSpots += link.capacity;
      byDonor.set(key, row);
    }
    const leaderboard = [...byDonor.values()]
      .sort((a, b) => b.helped - a.helped || b.donatedSpots - a.donatedSpots)
      .slice(0, 10);
    return {
      availableSpots: availableSpots(state, now),
      helped,
      activeLinks,
      leaderboard,
      turnstileSiteKey: turnstileSiteKey || null,
      waitlistEnabled: true,
      emailNotificationsConfigured: Boolean(resendApiKey && emailFrom),
    };
  }

  function checkHoneypotAndTiming(ctx, body, purpose, now) {
    if (body.website) throw new ApiError(400, 'bad_request', 'حصلت مشكلة في الطلب. حدّث الصفحة وجرّب تاني.');
    const payload = verifyPayload(secret, body.formToken);
    if (!payload || payload.purpose !== purpose || payload.visitorId !== ctx.visitorId) {
      throw new ApiError(400, 'bad_form_token', 'الجلسة انتهت. حدّث الصفحة وجرّب تاني.');
    }
    const age = now - payload.iat;
    if (age < minFormMs || age > 30 * MIN) {
      throw new ApiError(400, 'bad_form_token', 'استنى ثانية وجرّب تاني، أو حدّث الصفحة.');
    }
  }

  async function checkTurnstile(body, ctx) {
    if (!turnstileSecret) return;
    const token = body.turnstileToken;
    if (!token || typeof token !== 'string') {
      throw new ApiError(400, 'turnstile_required', 'كمّل التحقق إنك مش روبوت وجرّب تاني.');
    }
    try {
      const res = await fetchImpl('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ secret: turnstileSecret, response: token, remoteip: ctx.ip || '' }),
      });
      const data = await res.json();
      if (!data.success) throw new Error('turnstile failed');
    } catch (_) {
      throw new ApiError(400, 'turnstile_failed', 'التحقق ما نجحش. جرّب تاني.');
    }
  }

  function consumeChallenge(state, ctx, body, purpose, now, requirePow) {
    const idx = state.challenges.findIndex((c) => c.id === body.challengeId);
    if (idx === -1) throw new ApiError(400, 'bad_challenge', 'التحقق انتهى. حدّث الصفحة وجرّب تاني.');
    const ch = state.challenges[idx];
    // Single-use: remove whatever happens next.
    state.challenges.splice(idx, 1);
    if (ch.purpose !== purpose || ch.visitorId !== ctx.visitorId || ch.ipHash !== ipHashOf(ctx) || ch.expiresAt <= now) {
      throw new ApiError(400, 'bad_challenge', 'التحقق انتهى. حدّث الصفحة وجرّب تاني.');
    }
    if (requirePow) {
      const nonce = body.powNonce;
      if (!Number.isInteger(nonce) || nonce < 0 || nonce > 50_000_000 || !powOk(ch.prefix, nonce, ch.difficulty)) {
        throw new ApiError(400, 'bad_pow', 'التحقق ما اكتملش. جرّب تاني.');
      }
    }
  }

  function pickLink(state, now, { visitorId, excludeLinkId = null, excludeDonorId = null }) {
    const candidates = state.links
      .filter((l) => spotsFor(state, l, now) > 0)
      .filter((l) => l.donorVisitorId !== visitorId)
      .filter((l) => l.id !== excludeLinkId)
      .sort((a, b) => {
        // Pack fuller links first so fresh links stay available longer.
        const usedA = a.confirmed + reservedFor(state, a.id, now);
        const usedB = b.confirmed + reservedFor(state, b.id, now);
        return usedB - usedA || a.createdAt - b.createdAt;
      });
    if (excludeDonorId) {
      const differentDonor = candidates.find((l) => l.donorVisitorId !== excludeDonorId);
      if (differentDonor) return differentDonor;
    }
    return candidates[0] || null;
  }

  function createClaim(state, ctx, now, link, chainId, replacementUsed) {
    const claim = {
      id: randomId(18),
      chainId: chainId || randomId(12),
      visitorId: ctx.visitorId,
      ipHash: ipHashOf(ctx),
      uaHash: uaHashOf(ctx),
      linkId: link.id,
      donorVisitorId: link.donorVisitorId,
      status: 'active',
      replacementUsed: Boolean(replacementUsed),
      createdAt: now,
      expiresAt: now + CLAIM_TTL_MS,
    };
    state.claims.push(claim);
    link.lastClaimAt = now;
    const token = decryptText(encKey, link.encToken);
    return {
      claim,
      body: {
        ok: true,
        code: 'claimed',
        claimId: claim.id,
        inviteUrl: `https://app.instinct.com/invite?t=${token}`,
        expiresAt: claim.expiresAt,
        replacementUsed: claim.replacementUsed,
        message: 'خدت دعوة. افتح اللينك وسجّل بسرعة، وبعدها ارجع قولنا اشتغلت ولا لأ.',
      },
    };
  }

  function cooldownUntil(state, ctx, now) {
    const ipHash = ipHashOf(ctx);
    let until = 0;
    for (const c of state.cooldowns) {
      if ((c.visitorId === ctx.visitorId || c.ipHash === ipHash) && c.until > now) until = Math.max(until, c.until);
    }
    return until;
  }

  async function stats() {
    const now = nowFn();
    return store.transact((state) => {
      purge(state, now);
      return { status: 200, body: { ok: true, ...publicStats(state, now) } };
    });
  }

  async function challenge(ctx, body = {}) {
    const purpose = body.purpose;
    if (!['claim', 'donate', 'waitlist'].includes(purpose)) {
      throw new ApiError(400, 'bad_purpose', 'طلب غير صالح.');
    }
    const now = nowFn();
    return store.transact((state) => {
      purge(state, now);
      rateLimit(state, now, `challenge:ip:${ipHashOf(ctx)}`, 60, HOUR);
      rateLimit(state, now, `challenge:vis:${ctx.visitorId}`, 60, HOUR);
      const id = randomId(16);
      const prefix = hmacHex(secret, `pow:${id}:${ctx.visitorId}:${now}`);
      const ch = {
        id, purpose, visitorId: ctx.visitorId, ipHash: ipHashOf(ctx),
        prefix, difficulty: powDifficulty, createdAt: now, expiresAt: now + 5 * MIN, used: false,
      };
      state.challenges.push(ch);
      return {
        status: 200,
        body: {
          ok: true,
          challengeId: id,
          prefix,
          difficulty: powDifficulty,
          expiresAt: ch.expiresAt,
          formToken: signPayload(secret, { purpose, visitorId: ctx.visitorId, iat: now }),
          formTokenIssuedAt: now,
          minFormMs,
        },
      };
    });
  }

  async function claim(ctx, body = {}) {
    const now = nowFn();
    if (body.promise !== true) {
      throw new ApiError(400, 'promise_required', 'لازم توافق على الوعد الأول: لما تدخل، ترجّع دعواتك للي بعدك.');
    }
    checkHoneypotAndTiming(ctx, body, 'claim', now);
    await checkTurnstile(body, ctx);
    return store.transact((state) => {
      purge(state, now);
      consumeChallenge(state, ctx, body, 'claim', now, true);
      rateLimit(state, now, `claim:ip:${ipHashOf(ctx)}`, 10, HOUR);
      rateLimit(state, now, `claim:vis:${ctx.visitorId}`, 10, HOUR);
      rateLimit(state, now, 'claim:global', 1000, DAY);

      const ipHash = ipHashOf(ctx);
      // Idempotent re-show for the same visitor; never reveal to a different
      // visitor who merely shares an IP.
      const mine = state.claims.find((c) => c.visitorId === ctx.visitorId && c.status === 'active' && c.expiresAt > now);
      if (mine) {
        const link = state.links.find((l) => l.id === mine.linkId);
        if (link) {
          const token = decryptText(encKey, link.encToken);
          return { status: 200, body: { ok: true, code: 'already_claimed', claimId: mine.id, inviteUrl: `https://app.instinct.com/invite?t=${token}`, expiresAt: mine.expiresAt, replacementUsed: mine.replacementUsed, message: 'دي نفس الدعوة المحجوزة ليك. كمّل التسجيل وبعدها بلّغنا بالنتيجة.' } };
        }
      }
      const othersActive = state.claims.find((c) => c.ipHash === ipHash && c.visitorId !== ctx.visitorId && c.status === 'active' && c.expiresAt > now);
      if (othersActive) {
        throw new ApiError(409, 'active_claim_exists', 'فيه دعوة محجوزة حاليًا من نفس الشبكة. استنى لما الحجز يخلص أو كمّل التسجيل من نفس المتصفح.');
      }

      // Fulfil a pending one-time replacement before any fresh claim.
      const awaiting = state.claims.find((c) => c.visitorId === ctx.visitorId && c.status === 'awaiting_replacement' && c.replacementExpiresAt > now);
      if (awaiting) {
        const link = pickLink(state, now, { visitorId: ctx.visitorId, excludeLinkId: awaiting.linkId, excludeDonorId: awaiting.donorVisitorId });
        if (!link) return { status: 200, body: { ok: false, code: 'no_invites', message: 'لسه مفيش بديل متاح. سيب إيميلك في قائمة الانتظار أو جرّب بعد شوية، وبديلك الواحد لسه محفوظ لمدة ٢٤ ساعة من بلاغك.' } };
        awaiting.status = 'replaced';
        const made = createClaim(state, ctx, now, link, awaiting.chainId, true);
        return { status: 200, body: { ...made.body, code: 'replacement_claimed' } };
      }

      const until = cooldownUntil(state, ctx, now);
      if (until > now) {
        const days = Math.max(1, Math.ceil((until - now) / DAY));
        throw new ApiError(429, 'cooldown', `أنت خدت دعوة قبل كده. تقدر تطلب تاني بعد حوالي ${days} يوم، عشان الفرصة توصل لغيرك.`);
      }

      const link = pickLink(state, now, { visitorId: ctx.visitorId });
      if (!link) {
        return { status: 200, body: { ok: false, code: 'no_invites', message: 'الدعوات خلصت دلوقتي. سيب إيميلك تحت وهنبعتلك مرة واحدة أول ما تنزل دعوات جديدة، أو ارجع جرّب بعد شوية.' } };
      }
      const made = createClaim(state, ctx, now, link, null, false);
      return { status: 200, body: made.body };
    });
  }

  async function report(ctx, body = {}) {
    const now = nowFn();
    if (!body.claimId || typeof body.claimId !== 'string' || body.claimId.length > 80) {
      throw new ApiError(400, 'bad_claim', 'طلب غير صالح.');
    }
    if (!['worked', 'failed'].includes(body.outcome)) {
      throw new ApiError(400, 'bad_outcome', 'طلب غير صالح.');
    }
    if (body.website) throw new ApiError(400, 'bad_request', 'حصلت مشكلة في الطلب.');
    // No Turnstile/PoW here by design: reporting requires the unguessable
    // claimId bound to the claimant's signed cookie, plus rate limits.
    return store.transact((state) => {
      purge(state, now);
      rateLimit(state, now, `report:ip:${ipHashOf(ctx)}`, 20, HOUR);
      rateLimit(state, now, `report:vis:${ctx.visitorId}`, 20, HOUR);
      const claimRow = state.claims.find((c) => c.id === body.claimId);
      if (!claimRow || claimRow.visitorId !== ctx.visitorId) {
        throw new ApiError(404, 'claim_not_found', 'مش لاقيين الحجز ده. لو سجّلت خلاص، مبروك، ومتطلبش دعوة تانية.');
      }
      if (claimRow.status === 'worked') {
        return { status: 200, body: { ok: true, code: 'already_worked', message: 'مسجّل عندنا إنها اشتغلت. مبروك، ومتنساش ترجّع دعواتك هنا للي بعدك.' } };
      }
      if (['replaced', 'awaiting_replacement'].includes(claimRow.status)) {
        return { status: 200, body: { ok: true, code: 'already_reported', message: 'بلاغك مسجّل. خد البديل من خطوة «خد دعوة» لو لسه ما خدتوش.' } };
      }
      if (claimRow.status === 'failed_final') {
        return { status: 200, body: { ok: true, code: 'already_reported', message: 'بلاغك مسجّل، والبديل الواحد اتستخدم. جرّب تاني بعد يوم لو لسه محتاج دعوة.' } };
      }
      if (now - claimRow.createdAt > DAY) {
        throw new ApiError(410, 'claim_too_old', 'الحجز ده قديم. لو لسه ما دخلتش، اطلب دعوة جديدة.');
      }
      const link = state.links.find((l) => l.id === claimRow.linkId);

      if (body.outcome === 'worked') {
        claimRow.status = 'worked';
        claimRow.reportedAt = now;
        if (link) {
          link.confirmed += 1;
          if (link.confirmed >= link.capacity && reservedFor(state, link.id, now) === 0) link.status = 'exhausted';
        }
        state.cooldowns.push({ visitorId: ctx.visitorId, ipHash: ipHashOf(ctx), until: now + SUCCESS_COOLDOWN_MS, reason: 'worked' });
        return { status: 200, body: { ok: true, code: 'worked', message: 'مبروك! اتحسبت للي ناولك الدعوة. اطلب لينك دعوتك من Instinct وحطّه هنا عشان اللي بعدك يدخل.' } };
      }

      // outcome === failed
      claimRow.reportedAt = now;
      if (link) {
        link.failedBy = link.failedBy || [];
        const reporterKey = `${ctx.visitorId}|${ipHashOf(ctx)}`;
        const distinctVisitors = new Set(link.failedBy.map((f) => f.visitorId));
        const distinctIps = new Set(link.failedBy.map((f) => f.ipHash));
        if (!link.failedBy.some((f) => `${f.visitorId}|${f.ipHash}` === reporterKey)) {
          link.failedBy.push({ visitorId: ctx.visitorId, ipHash: ipHashOf(ctx), at: now });
          distinctVisitors.add(ctx.visitorId);
          distinctIps.add(ipHashOf(ctx));
        }
        if (distinctVisitors.size >= FAILURE_RETIRE_THRESHOLD && distinctIps.size >= FAILURE_RETIRE_THRESHOLD && link.status === 'active') {
          link.status = 'retired';
          link.retiredAt = now;
          link.retireReason = 'failure_reports';
        }
      }

      if (claimRow.replacementUsed) {
        claimRow.status = 'failed_final';
        state.cooldowns.push({ visitorId: ctx.visitorId, ipHash: ipHashOf(ctx), until: now + FAILURE_COOLDOWN_MS, reason: 'failed_twice' });
        return { status: 200, body: { ok: true, code: 'failed_no_replacement', message: 'سجّلنا إن البديل كمان ما اشتغلش، وشلنا اللينك من التداول لو اتكرر البلاغ. جرّب تاني بعد يوم.' } };
      }

      const replacement = pickLink(state, now, {
        visitorId: ctx.visitorId,
        excludeLinkId: claimRow.linkId,
        excludeDonorId: claimRow.donorVisitorId,
      });
      if (!replacement) {
        claimRow.status = 'awaiting_replacement';
        claimRow.replacementExpiresAt = now + REPLACEMENT_WINDOW_MS;
        return { status: 200, body: { ok: true, code: 'failed_awaiting_replacement', message: 'سجّلنا البلاغ. مفيش بديل متاح اللحظة دي، وبديلك الواحد محفوظ ٢٤ ساعة: ارجع لخطوة «خد دعوة» أول ما تنزل دعوات.' } };
      }
      claimRow.status = 'replaced';
      const made = createClaim(state, ctx, now, replacement, claimRow.chainId, true);
      return { status: 200, body: { ...made.body, code: 'replacement_claimed', message: 'سجّلنا إن الأولى ما اشتغلتش، وده البديل الواحد من متبرع تاني. سجّل بسرعة وبلّغنا بالنتيجة.' } };
    });
  }

  function insertDonations(state, now, ctx, parsedList, donorName) {
    let accepted = 0;
    let rejected = 0;
    const seenInBatch = new Set();
    for (const parsed of parsedList) {
      if (!parsed) { rejected += 1; continue; }
      const hash = tokenHashOf(parsed.token);
      if (seenInBatch.has(hash) || state.links.some((l) => l.hash === hash)) { rejected += 1; continue; }
      seenInBatch.add(hash);
      state.links.push({
        id: randomId(12),
        hash,
        encToken: encryptText(encKey, parsed.token),
        donorVisitorId: ctx.visitorId,
        donorName,
        capacity: LINK_CAPACITY,
        confirmed: 0,
        failedBy: [],
        status: 'active',
        createdAt: now,
        lastClaimAt: null,
      });
      accepted += 1;
    }
    return { accepted, rejected };
  }

  async function notifyWaitlist() {
    if (!resendApiKey || !emailFrom) return { attempted: 0, sent: 0 };
    const now = nowFn();
    const batch = await store.transact((state) => {
      purge(state, now);
      const spots = availableSpots(state, now);
      if (spots <= 0 || state.waitlist.length === 0) return [];
      const take = state.waitlist.slice(0, spots);
      const emails = take.map((w) => {
        try { return decryptText(encKey, w.encEmail); } catch (_) { return null; }
      }).filter(Boolean);
      // Privacy promise: attempted addresses are removed from the queue.
      const hashes = new Set(take.map((w) => w.emailHash));
      state.waitlist = state.waitlist.filter((w) => !hashes.has(w.emailHash));
      return emails;
    });
    let sent = 0;
    for (const email of batch) {
      try {
        const linkLine = siteUrl ? `\nخد دعوتك من هنا: ${siteUrl}\n` : '\nارجع للموقع وخد دعوتك بسرعة، الأماكن محدودة.\n';
        const res = await fetchImpl('https://api.resend.com/emails', {
          method: 'POST',
          headers: { authorization: `Bearer ${resendApiKey}`, 'content-type': 'application/json' },
          body: JSON.stringify({
            from: emailFrom,
            to: [email],
            subject: 'نزلت دعوات Instinct جديدة',
            text: `أهلًا،\n\nنزلت دعوات Instinct مجانية جديدة في موقع تبادل الدعوات.${linkLine}\nالدعوة مجانية، ومتدفعش لحد مقابلها. دي الرسالة الوحيدة اللي هنبعتها، وإيميلك اتشال من قائمة الانتظار.`,
          }),
        });
        if (res && res.ok) sent += 1;
      } catch (_) { /* address already removed per privacy promise */ }
    }
    return { attempted: batch.length, sent };
  }

  async function donate(ctx, body = {}) {
    const now = nowFn();
    checkHoneypotAndTiming(ctx, body, 'donate', now);
    await checkTurnstile(body, ctx);
    const raw = typeof body.links === 'string' ? body.links : '';
    if (raw.length > 2000) throw new ApiError(400, 'too_large', 'النص طويل زيادة.');
    const lines = raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (lines.length === 0) throw new ApiError(400, 'no_links', 'الصق لينك دعوة واحد على الأقل.');
    if (lines.length > 3) throw new ApiError(400, 'too_many_links', 'حط ٣ لينكات بالكتير في المرة، لينك في كل سطر.');
    const parsedList = lines.map(parseInviteLink);
    const donorName = sanitizeDonorName(body.donorName);

    const result = await store.transact((state) => {
      purge(state, now);
      consumeChallenge(state, ctx, body, 'donate', now, true);
      rateLimit(state, now, `donate:ip:${ipHashOf(ctx)}`, 5, DAY);
      rateLimit(state, now, `donate:vis:${ctx.visitorId}`, 5, DAY);
      rateLimit(state, now, 'donate:global', 200, DAY);
      const acceptedToday = rateCount(state, now, `donate-links:vis:${ctx.visitorId}`, DAY);
      const fresh = parsedList.filter(Boolean).length;
      if (acceptedToday + fresh > 9) {
        throw new ApiError(429, 'donate_cap', 'وصلت لحد التبرع اليومي. شكرًا ليك، وجرّب بكرة لو معاك دعوات تانية.');
      }
      const { accepted, rejected } = insertDonations(state, now, ctx, parsedList, donorName);
      for (let i = 0; i < accepted; i += 1) state.rate.push({ key: `donate-links:vis:${ctx.visitorId}`, ts: now });
      return {
        status: 200,
        body: {
          ok: accepted > 0,
          code: accepted > 0 ? 'donated' : 'none_accepted',
          accepted,
          rejected,
          availableSpots: availableSpots(state, now),
          message: accepted > 0
            ? `شكرًا! اتقبل ${accepted} لينك، وكل لينك يقدر يدخّل لحد ١٠ ناس. اسمك هيظهر في لوحة الشرف كل ما حد يدخل بدعوتك ويأكد.`
            : 'ما اتقبلش أي لينك. اتأكد إن اللينك شكله https://app.instinct.com/invite?t=... وإنه ما اتحطش هنا قبل كده.',
        },
      };
    });
    if (result.body.accepted > 0) {
      // Fire-and-forget from the donor's perspective, but awaited so
      // serverless execution does not freeze mid-send.
      try { await notifyWaitlist(); } catch (_) { /* queue already handled */ }
    }
    return result;
  }

  async function waitlist(ctx, body = {}) {
    const now = nowFn();
    checkHoneypotAndTiming(ctx, body, 'waitlist', now);
    await checkTurnstile(body, ctx);
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    if (!EMAIL_RE.test(email) || email.length > 254) {
      throw new ApiError(400, 'bad_email', 'اكتب إيميل صحيح عشان نعرف نوصلك.');
    }
    return store.transact((state) => {
      purge(state, now);
      consumeChallenge(state, ctx, body, 'waitlist', now, false);
      rateLimit(state, now, `waitlist:ip:${ipHashOf(ctx)}`, 5, DAY);
      rateLimit(state, now, `waitlist:vis:${ctx.visitorId}`, 5, DAY);
      if (availableSpots(state, now) > 0) {
        return { status: 200, body: { ok: false, code: 'invites_available', message: 'فيه دعوات متاحة دلوقتي! ارجع لخطوة «خد دعوة» وخد واحدة على طول بدل الانتظار.' } };
      }
      const emailHash = emailHashOf(email);
      if (!state.waitlist.some((w) => w.emailHash === emailHash)) {
        if (state.waitlist.length >= 5000) throw new ApiError(429, 'waitlist_full', 'قائمة الانتظار مليانة دلوقتي. جرّب ترجع للموقع بعد شوية.');
        state.waitlist.push({ emailHash, encEmail: encryptText(encKey, email), createdAt: now });
      }
      const notifyNote = resendApiKey && emailFrom
        ? 'هنبعتلك رسالة واحدة أول ما تنزل دعوات، وبعدها إيميلك هيتشال من القائمة.'
        : 'تنبيه الإيميل مش مفعّل عند صاحب الموقع لسه، فإيميلك محفوظ في القائمة لحد ما يفعّله أو تنزل دعوات وترجع تاخدها بنفسك.';
      return { status: 200, body: { ok: true, code: 'waitlisted', message: `تمام، أنت في قائمة الانتظار. ${notifyNote}` } };
    });
  }

  async function admin(ctx, body = {}) {
    if (!adminToken) throw new ApiError(503, 'admin_disabled', 'لوحة الإدارة مش مفعّلة.');
    const provided = ctx.adminTokenProvided || '';
    if (!timingSafeEqualStr(provided, adminToken)) {
      throw new ApiError(401, 'unauthorized', 'غير مصرح.');
    }
    const now = nowFn();
    const action = body.action;
    if (action === 'seed') {
      const raw = typeof body.links === 'string' ? body.links : '';
      const lines = raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      if (lines.length === 0 || lines.length > 20) throw new ApiError(400, 'bad_seed', 'حط من لينك لحد ٢٠ لينك، لينك في كل سطر.');
      const parsedList = lines.map(parseInviteLink);
      const donorName = sanitizeDonorName(body.donorName || 'صاحب الموقع');
      const result = await store.transact((state) => {
        purge(state, now);
        const { accepted, rejected } = insertDonations(state, now, { visitorId: 'admin-seed' }, parsedList, donorName);
        return { status: 200, body: { ok: true, accepted, rejected, availableSpots: availableSpots(state, now) } };
      });
      if (result.body.accepted > 0) { try { await notifyWaitlist(); } catch (_) {} }
      return result;
    }
    return store.transact((state) => {
      purge(state, now);
      if (action === 'stats') {
        return {
          status: 200,
          body: {
            ok: true,
            ...publicStats(state, now),
            waitlistCount: state.waitlist.length,
            totalLinks: state.links.length,
            activeClaims: state.claims.filter((c) => c.status === 'active').length,
            links: state.links.slice(-100).map((l) => ({
              id: l.id,
              hashPrefix: l.hash.slice(0, 8),
              donorName: l.donorName,
              status: l.status,
              confirmed: l.confirmed,
              reserved: reservedFor(state, l.id, now),
              spots: spotsFor(state, l, now),
              failureReports: (l.failedBy || []).length,
              createdAt: l.createdAt,
            })),
          },
        };
      }
      if (action === 'retire') {
        const link = state.links.find((l) => l.id === body.linkId)
          || state.links.find((l) => body.hashPrefix && l.hash.startsWith(String(body.hashPrefix)));
        if (!link) throw new ApiError(404, 'link_not_found', 'اللينك مش موجود.');
        link.status = 'retired';
        link.retiredAt = now;
        link.retireReason = 'admin';
        return { status: 200, body: { ok: true, retired: link.id, availableSpots: availableSpots(state, now) } };
      }
      if (action === 'waitlistCount') {
        return { status: 200, body: { ok: true, waitlistCount: state.waitlist.length } };
      }
      if (action === 'purge') {
        const before = { claims: state.claims.length, challenges: state.challenges.length, rate: state.rate.length };
        purge(state, now);
        state.claims = state.claims.filter((c) => c.status === 'active' || c.status === 'awaiting_replacement' || now - c.createdAt < DAY);
        return { status: 200, body: { ok: true, before, after: { claims: state.claims.length, challenges: state.challenges.length, rate: state.rate.length } } };
      }
      throw new ApiError(400, 'bad_action', 'إجراء غير معروف.');
    });
  }

  return { stats, challenge, claim, report, donate, waitlist, admin };
}

module.exports = {
  createService, defaultState, parseInviteLink, sanitizeDonorName,
  ApiError, MaintenanceError, LINK_CAPACITY,
};
