'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createService, parseInviteLink, sanitizeDonorName } = require('../lib/core');
const { MemoryStore } = require('../lib/store');
const { solvePow, powOk } = require('../lib/crypto-util');

let seq = 0;
function ctx() {
  seq += 1;
  return { visitorId: `visitor-${seq}-abcdefgh`, ip: `203.0.113.${seq}`, ua: 'test-agent' };
}
function makeService(extra = {}) {
  return createService({
    store: new MemoryStore(),
    secret: 'test-secret-that-is-long-enough-0123456789',
    adminToken: 'admin-token-for-tests',
    powDifficulty: 8,
    minFormMs: 0,
    ...extra,
  });
}
async function proof(service, c, purpose) {
  const { body } = await service.challenge(c, { purpose });
  return {
    challengeId: body.challengeId,
    formToken: body.formToken,
    powNonce: solvePow(body.prefix, body.difficulty),
  };
}
async function donate(service, c, links, donorName) {
  return service.donate(c, { links, donorName, website: '', ...(await proof(service, c, 'donate')) });
}
async function claim(service, c) {
  return service.claim(c, { promise: true, website: '', ...(await proof(service, c, 'claim')) });
}
const link = (token) => `https://app.instinct.com/invite?t=${token}`;

test('invite URL validation is strict and strips extra params', () => {
  assert.equal(parseInviteLink(link('abcDEF123_-xyz') + '&preview=whatsapp#x').url, link('abcDEF123_-xyz'));
  assert.equal(parseInviteLink('http://app.instinct.com/invite?t=abcDEF123_-xyz'), null);
  assert.equal(parseInviteLink('https://app.instinct.com.evil.com/invite?t=abcDEF123_-xyz'), null);
  assert.equal(parseInviteLink('https://instinct.com/invite?t=abcDEF123_-xyz'), null);
  assert.equal(parseInviteLink('https://app.instinct.com/login?t=abcDEF123_-xyz'), null);
  assert.equal(parseInviteLink('https://app.instinct.com/invite?t=short'), null);
  assert.equal(parseInviteLink('https://app.instinct.com/invite?t=has%20space12345'), null);
  assert.equal(parseInviteLink('not a url'), null);
});

test('donor names are sanitised', () => {
  assert.equal(sanitizeDonorName('<script>alert(1)</script>'), 'script alert1 script');
  assert.equal(sanitizeDonorName('زوروا www.spam.com'), 'فاعل خير');
  assert.equal(sanitizeDonorName('  أحمد   من دمنهور '), 'أحمد من دمنهور');
  assert.equal(sanitizeDonorName(''), 'فاعل خير');
});

test('promise is required before claiming', async () => {
  const service = makeService();
  const donor = ctx(); const guest = ctx();
  await donate(service, donor, link('tokenPromise01'));
  await assert.rejects(
    service.claim(guest, { promise: false, website: '', ...(await proof(service, guest, 'claim')) }),
    (err) => err.code === 'promise_required',
  );
});

test('donate validation, dedupe and capacity accounting', async () => {
  const service = makeService();
  const donor = ctx();
  const res = await donate(service, donor, [
    link('tokenAlpha0001') + '&utm=x',
    link('tokenAlpha0001'), // duplicate in batch
    'https://evil.example/invite?t=tokenAlpha0002',
  ].join('\n'), 'متبرع أول');
  assert.equal(res.body.accepted, 1);
  assert.equal(res.body.rejected, 2);
  const again = await donate(service, ctx(), link('tokenAlpha0001'));
  assert.equal(again.body.accepted, 0);
  const stats = await service.stats();
  assert.equal(stats.body.availableSpots, 10);
  assert.equal(stats.body.activeLinks, 1);
  assert.equal(stats.body.leaderboard[0].donatedSpots, 10);
});

test('claim flow: one active claim, same-IP stranger blocked, donor cannot claim own', async () => {
  const service = makeService();
  const donor = ctx(); const guest = ctx();
  await donate(service, donor, link('tokenClaim0001'));

  const own = await claim(service, donor);
  assert.equal(own.body.code, 'no_invites');

  const first = await claim(service, guest);
  assert.equal(first.body.code, 'claimed');
  assert.equal(first.body.inviteUrl, link('tokenClaim0001'));

  const again = await claim(service, guest);
  assert.equal(again.body.code, 'already_claimed');
  assert.equal(again.body.claimId, first.body.claimId);

  const strangerSameIp = { visitorId: 'stranger-visitor-xyz', ip: guest.ip, ua: 'other' };
  await assert.rejects(claim(service, strangerSameIp), (err) => err.code === 'active_claim_exists');
});

test('worked report credits donor once and starts cooldown', async () => {
  const service = makeService();
  const donor = ctx(); const guest = ctx();
  await donate(service, donor, link('tokenWorked001'), 'أحمد');
  const claimed = await claim(service, guest);
  const report = await service.report(guest, { claimId: claimed.body.claimId, outcome: 'worked' });
  assert.equal(report.body.code, 'worked');
  const dupe = await service.report(guest, { claimId: claimed.body.claimId, outcome: 'worked' });
  assert.equal(dupe.body.code, 'already_worked');
  const stats = await service.stats();
  assert.equal(stats.body.helped, 1);
  assert.equal(stats.body.leaderboard[0].name, 'أحمد');
  assert.equal(stats.body.leaderboard[0].helped, 1);
  assert.equal(stats.body.availableSpots, 9);
  await assert.rejects(claim(service, guest), (err) => err.code === 'cooldown');
});

test('failed report gives exactly one replacement from another donor', async () => {
  const service = makeService();
  const donorA = ctx(); const donorB = ctx(); const guest = ctx();
  await donate(service, donorA, link('tokenFailA0001'), 'أ');
  await donate(service, donorB, link('tokenFailB0001'), 'ب');
  const first = await claim(service, guest);
  assert.equal(first.body.inviteUrl, link('tokenFailA0001'));
  const replacement = await service.report(guest, { claimId: first.body.claimId, outcome: 'failed' });
  assert.equal(replacement.body.code, 'replacement_claimed');
  assert.equal(replacement.body.inviteUrl, link('tokenFailB0001'));
  const secondFail = await service.report(guest, { claimId: replacement.body.claimId, outcome: 'failed' });
  assert.equal(secondFail.body.code, 'failed_no_replacement');
  assert.equal(secondFail.body.inviteUrl, undefined);
});

test('link is retired after 3 independent failure reports', async () => {
  const service = makeService();
  const donor = ctx();
  await donate(service, donor, link('tokenRetire001'));
  for (let i = 0; i < 3; i += 1) {
    const guest = ctx();
    const claimed = await claim(service, guest);
    assert.equal(claimed.body.code, i < 3 ? 'claimed' : 'no_invites');
    await service.report(guest, { claimId: claimed.body.claimId, outcome: 'failed' });
  }
  const stats = await service.stats();
  assert.equal(stats.body.availableSpots, 0);
  const next = await claim(service, ctx());
  assert.equal(next.body.code, 'no_invites');
});

test('capacity: 10 reservations exhaust a link', async () => {
  const service = makeService();
  await donate(service, ctx(), link('tokenCapacity1'));
  for (let i = 0; i < 10; i += 1) {
    const res = await claim(service, ctx());
    assert.equal(res.body.code, 'claimed');
  }
  const eleventh = await claim(service, ctx());
  assert.equal(eleventh.body.code, 'no_invites');
  const stats = await service.stats();
  assert.equal(stats.body.availableSpots, 0);
});

test('proof-of-work is enforced and challenges are single-use', async () => {
  const service = makeService();
  await donate(service, ctx(), link('tokenPow000001'));
  const guest = ctx();
  const { body } = await service.challenge(guest, { purpose: 'claim' });
  const goodNonce = solvePow(body.prefix, body.difficulty);
  let badNonce = goodNonce + 1;
  while (powOk(body.prefix, badNonce, body.difficulty)) badNonce += 1;
  await assert.rejects(
    service.claim(guest, { promise: true, website: '', challengeId: body.challengeId, formToken: body.formToken, powNonce: badNonce }),
    (err) => err.code === 'bad_pow' || err.code === 'bad_challenge',
  );
  // The challenge was consumed by the failed attempt.
  await assert.rejects(
    service.claim(guest, { promise: true, website: '', challengeId: body.challengeId, formToken: body.formToken, powNonce: goodNonce }),
    (err) => err.code === 'bad_challenge',
  );
});

test('honeypot and claim rate limit reject bots', async () => {
  const service = makeService();
  const guest = ctx();
  const p = await proof(service, guest, 'claim');
  await assert.rejects(
    service.claim(guest, { promise: true, website: 'http://spam.example', ...p }),
    (err) => err.code === 'bad_request',
  );
  const spammer = ctx();
  for (let i = 0; i < 10; i += 1) {
    const res = await claim(service, spammer);
    assert.equal(res.body.code, 'no_invites');
  }
  await assert.rejects(claim(service, spammer), (err) => err.code === 'rate_limited');
});

test('waitlist dedupes by email and refuses while invites exist', async () => {
  const service = makeService();
  const a = ctx(); const b = ctx();
  const join = async (c) => service.waitlist(c, {
    email: 'Person@Example.com', website: '', ...(await proof(service, c, 'waitlist')),
  });
  assert.equal((await join(a)).body.code, 'waitlisted');
  assert.equal((await join(b)).body.code, 'waitlisted');
  const adminStats = await service.admin({ adminTokenProvided: 'admin-token-for-tests' }, { action: 'stats' });
  assert.equal(adminStats.body.waitlistCount, 1);

  await donate(service, ctx(), link('tokenWaitlist1'));
  const c = ctx();
  const res = await service.waitlist(c, {
    email: 'other@example.com', website: '', ...(await proof(service, c, 'waitlist')),
  });
  assert.equal(res.body.code, 'invites_available');
});

test('admin requires token, can seed and retire', async () => {
  const service = makeService();
  await assert.rejects(
    service.admin({ adminTokenProvided: 'wrong' }, { action: 'stats' }),
    (err) => err.code === 'unauthorized',
  );
  const seeded = await service.admin(
    { adminTokenProvided: 'admin-token-for-tests' },
    { action: 'seed', links: link('tokenSeed00001'), donorName: 'صاحب الموقع' },
  );
  assert.equal(seeded.body.accepted, 1);
  const stats = await service.admin({ adminTokenProvided: 'admin-token-for-tests' }, { action: 'stats' });
  const linkId = stats.body.links[0].id;
  assert.equal(stats.body.links[0].hashPrefix.length, 8);
  const retired = await service.admin(
    { adminTokenProvided: 'admin-token-for-tests' },
    { action: 'retire', linkId },
  );
  assert.equal(retired.body.availableSpots, 0);
});

test('stored state never contains a plaintext invite token', async () => {
  const store = new MemoryStore();
  const service = makeService({ store });
  await donate(service, ctx(), link('tokenSecret001'));
  assert.equal(JSON.stringify(store.state).includes('tokenSecret001'), false);
});

/* ---- Vercel Blob adapter (fake client with real CAS semantics) ---- */
const { BlobStore } = require('../lib/store');
const { ApiError } = require('../lib/core');

function fakeBlobClient() {
  const box = { text: null, etag: 0, puts: 0, lastPutOpts: null, lastGetOpts: null };
  const delay = () => new Promise((r) => setTimeout(r, 3));
  return {
    box,
    async get(pathname, opts) {
      box.lastGetOpts = opts;
      await delay();
      if (box.text === null) return null;
      return {
        statusCode: 200,
        stream: new Response(box.text).body,
        blob: { etag: `etag-${box.etag}`, pathname },
      };
    },
    async put(pathname, body, opts) {
      box.lastPutOpts = opts;
      await delay();
      if (box.text !== null && opts.allowOverwrite === false && !opts.ifMatch) {
        throw new Error('This blob already exists');
      }
      if (opts.ifMatch && opts.ifMatch !== `etag-${box.etag}`) {
        const err = new Error('precondition failed');
        err.name = 'BlobPreconditionFailedError';
        throw err;
      }
      box.text = body;
      box.etag += 1;
      box.puts += 1;
      return { pathname, etag: `etag-${box.etag}` };
    },
  };
}

test('blob store: private create-only first write, origin reads', async () => {
  const client = fakeBlobClient();
  const store = new BlobStore({ token: 'test-token', client, sleep: async () => {} });
  await store.transact((state) => { state.rate.push({ key: 'a', ts: 1 }); });
  assert.equal(client.box.lastGetOpts.access, 'private');
  assert.equal(client.box.lastGetOpts.useCache, false);
  assert.equal(client.box.lastPutOpts.access, 'private');
  assert.equal(client.box.lastPutOpts.allowOverwrite, false);
  assert.equal(client.box.lastPutOpts.addRandomSuffix, false);
  // Second write must be conditional on the etag it read.
  await store.transact((state) => { state.rate.push({ key: 'b', ts: 2 }); });
  assert.match(client.box.lastPutOpts.ifMatch, /^etag-\d+$/);
  const read = await store.transact((state) => state.rate.map((r) => r.key));
  assert.deepEqual(read, ['a', 'b']);
});

test('blob store: unchanged state skips the write', async () => {
  const client = fakeBlobClient();
  const store = new BlobStore({ token: 't', client, sleep: async () => {} });
  await store.transact((state) => { state.rate.push({ key: 'a', ts: 1 }); });
  const puts = client.box.puts;
  await store.transact(() => 'read-only');
  assert.equal(client.box.puts, puts);
});

test('blob store: concurrent writers across instances lose no updates (CAS retry)', async () => {
  const client = fakeBlobClient();
  const a = new BlobStore({ token: 't', client, sleep: async () => {} });
  const b = new BlobStore({ token: 't', client, sleep: async () => {} });
  const jobs = [];
  for (let i = 0; i < 12; i += 1) {
    const store = i % 2 === 0 ? a : b;
    jobs.push(store.transact((state) => { state.rate.push({ key: `k${i}`, ts: i }); }));
  }
  await Promise.all(jobs);
  const keys = await a.transact((state) => state.rate.map((r) => r.key).sort());
  assert.equal(keys.length, 12);
  assert.equal(new Set(keys).size, 12);
});

test('blob store: deliberate ApiError side effects persist', async () => {
  const client = fakeBlobClient();
  const store = new BlobStore({ token: 't', client, sleep: async () => {} });
  await assert.rejects(
    store.transact((state) => {
      state.rate.push({ key: 'consumed-challenge', ts: 1 });
      throw new ApiError(400, 'bad_pow', 'nope');
    }),
    (err) => err.code === 'bad_pow',
  );
  const keys = await store.transact((state) => state.rate.map((r) => r.key));
  assert.deepEqual(keys, ['consumed-challenge']);
});

test('full claim flow works on the blob store', async () => {
  const client = fakeBlobClient();
  const service = makeService({ store: new BlobStore({ token: 't', client, sleep: async () => {} }) });
  const donor = ctx(); const guest = ctx();
  await donate(service, donor, link('tokenBlob00001'), 'متبرع');
  const claimed = await claim(service, guest);
  assert.equal(claimed.body.code, 'claimed');
  assert.equal(client.box.text.includes('tokenBlob00001'), false); // encrypted at rest
  const report = await service.report(guest, { claimId: claimed.body.claimId, outcome: 'worked' });
  assert.equal(report.body.code, 'worked');
  const stats = await service.stats();
  assert.equal(stats.body.helped, 1);
});
