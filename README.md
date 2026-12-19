# مرّر الدعوة — Instinct invite exchange

موقع عربي (RTL) لتبادل دعوات Instinct مجانًا: الزائر يوعد إنه يرجّع دعواته، ياخد لينك واحد محجوز ١٥ دقيقة، يبلّغ «اشتغلت/مشتغلتش» (بديل واحد فقط عند الفشل)، والمتبرعين يتحسب لهم في لوحة شرف. تصميم ونصوص أصلية، مش تابع لـ Instinct، والدعوات مش بتتباع.

Arabic RTL free invite-exchange web app: promise → one reserved invite link → report worked/failed (exactly one replacement) → donate up to 3 links → donor leaderboard → email waitlist when empty. Original copy/design/branding; not affiliated with Instinct.

## Architecture

- `public/` — static RTL frontend (no external fonts/images; inline SVG/CSS only).
- `api/` — Vercel serverless functions (plain Node, one file per endpoint).
- `lib/core.js` — all business + anti-abuse logic, shared by prod and tests.
- `lib/store.js` — persistence, one JSON state document mutated only through atomic `transact(fn)` read-modify-writes, three adapters:
  1. **Postgres** (`DATABASE_URL`, preferred if set): one JSONB row, transaction + advisory lock + `SELECT … FOR UPDATE`; schema auto-creates.
  2. **Vercel Blob** (`BLOB_READ_WRITE_TOKEN`, or `BLOB_STORE_ID` + Vercel OIDC): one **private** blob (`instinct-invites/state.json`), read from origin (`useCache:false`) with its ETag, written back with conditional `put(..., { ifMatch })` (verified in `@vercel/blob@3.0.0` types; lost races throw `BlobPreconditionFailedError` and are retried against fresh state, bounded at 10 attempts). First write is create-only. Unchanged state skips the write, so stats reads don't churn the blob.
  3. **In-memory**: local dev/tests only.
  
  **On Vercel or with `NODE_ENV=production`, missing storage config or a short `APP_SECRET` fails closed** with a friendly Arabic maintenance message instead of silently losing data. Either way two visitors can never reserve the same last spot.
- `server.js` — local dev server serving `public/` + the same `api/` handlers.
- Dependencies: `pg` (Postgres adapter) and `@vercel/blob` (Blob adapter), both lazily required.

## Anti-cheating (all server-side)

- Invite links strictly validated/normalised to `https://app.instinct.com/invite?t=<token>`; extra params stripped; dedupe by HMAC hash; tokens AES-256-GCM encrypted at rest; links are never listed publicly — only the single claimed link is revealed, only to its claimant.
- Signed HttpOnly SameSite visitor cookie; IP and UA stored only as HMAC hashes (never raw IP).
- One active claim per visitor/IP-hash; 15-minute reservation with slot accounting (capacity 10/link: reserved vs confirmed vs failed); 7-day cooldown after a confirmed success; exactly one replacement, from a different link and a different donor when avoidable; link retired after 3 independent failure reports (distinct visitors **and** IPs) or exhaustion; donors cannot claim their own link.
- DB-backed rate limits per IP-hash/visitor + global caps for claim/donate/waitlist/report/challenge; payload size limits; parameterised SQL; donor names sanitised (length/charset, no links/HTML) and rendered via `textContent`.
- Bot friction with no external account: honeypot + signed form-timing token + single-use server-issued proof-of-work (SHA-256, `POW_DIFFICULTY` default 17 bits ≈ 130k hashes, a few seconds on a phone) for claim and donate. Optional Cloudflare Turnstile when both keys are set.
- CSRF/origin checks + required custom header on POST APIs; CSP/security headers in `vercel.json`; `no-store` on APIs; generic errors that don't reveal whether a specific link exists.
- Donations: max 3/submission, daily caps, duplicate rejection. We deliberately do **not** server-fetch the official invite page to pre-validate links: Instinct's page is a JS app whose used-up state can't be read reliably server-side, and probing it with donated tokens risks burning/flagging them. The 3-independent-failure retirement rule handles dead links instead.
- Waitlist: email validated, deduped by HMAC, stored encrypted, rate-limited, deleted after a notification attempt or after 90 days. Notifications send via Resend only when configured; otherwise the queue is held for the admin and the UI says so honestly.
- Admin: `ADMIN_TOKEN` bearer-protected `/admin` page + `/api/admin` (stats, seed, retire by id/hash-prefix, waitlist count, purge). No secrets in the frontend; token lives only in page memory.

## Environment variables

| Variable | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | ✅ one of these two | Postgres connection string (Neon via Vercel Marketplace). `POSTGRES_URL` also accepted. Takes precedence if both are set. |
| `BLOB_READ_WRITE_TOKEN` | ✅ one of these two | Vercel Blob read-write token for a **private** Blob store. Injected automatically when you connect a Blob store to the project. (`BLOB_STORE_ID` + Vercel OIDC also works.) |
| `BLOB_STATE_PATHNAME` | optional | State blob pathname, default `instinct-invites/state.json`. |
| `APP_SECRET` | ✅ production | ≥32 random chars. Signs cookies/form tokens, HMACs IPs/tokens/emails, derives the encryption key. **Changing it invalidates stored encrypted links/emails — set once, keep safe.** |
| `ADMIN_TOKEN` | ✅ for admin | Long random token for `/admin`. Without it the admin API is disabled. |
| `SITE_URL` | recommended | Public site URL, used as the link in waitlist emails. |
| `INVITE_ENCRYPTION_KEY` | optional | Separate AES key (base64 32 bytes or a long passphrase). Defaults to a key derived from `APP_SECRET`. |
| `POW_DIFFICULTY` | optional | Proof-of-work bits, clamped 8–20, default 17. |
| `TURNSTILE_SITE_KEY` + `TURNSTILE_SECRET_KEY` | optional | Enables Cloudflare Turnstile on claim/donate/waitlist. |
| `RESEND_API_KEY` + `EMAIL_FROM` | optional | Enables one-time waitlist notification emails via Resend. `EMAIL_FROM` must be on a Resend-verified domain. |

Generate secrets with e.g. `openssl rand -hex 32`.

## Deploy to Vercel (exact steps)

1. Push this folder to a Git repo (or use `vercel` CLI from this folder once the Vercel account is connected).
2. In Vercel: **Add New → Project → Import** the repo. Framework preset: **Other**. No build command, no output directory override — `public/` is served statically and `api/` becomes serverless functions automatically.
3. Storage — pick one:
   - **Fastest (recommended for immediate launch): Storage → Create → Blob**, access **Private**, connect it to the project. This injects `BLOB_READ_WRITE_TOKEN` automatically. No code change needed; the app detects it.
   - **Or Postgres: Storage → Create Database → Neon (Postgres)**, connect it; this injects `DATABASE_URL`. Prefer this if you expect heavy traffic later — it serialises with a real lock instead of CAS retries. If both are connected, Postgres wins.
4. **Settings → Environment Variables**: add `APP_SECRET` and `ADMIN_TOKEN` (Production + Preview), plus `SITE_URL` once you know the domain, and any optional keys above.
5. **Deploy**. The Postgres schema / Blob state object auto-create on the first API request.
6. Seed the first invites: open `https://<your-domain>/admin`, paste `ADMIN_TOKEN`, use «زرع دعوات أولية» with your own invite link(s). Or just use the public donate form.
7. Smoke test: homepage stats show your seeded spots → claim one invite from a private window → report «اشتغلت» → check the leaderboard credited the donor.

> Recommendation: launch now on **private Vercel Blob** (zero extra provisioning, CAS-atomic at this traffic level), and move to Neon Postgres later only if contention/retries ever show up in logs. State format is identical, so migration is copying one JSON document.

## Local development

```bash
npm install   # only needed for the pg driver; tests/dev run without it
npm test      # core logic tests (in-memory store)
npm start     # http://localhost:4173  (in-memory store, dev secret, data resets)
```

For a local run against real Postgres: `DATABASE_URL=... APP_SECRET=... ADMIN_TOKEN=... npm start`.

## Admin

`/admin` with `ADMIN_TOKEN`: stats (spots/helped/waitlist/links with hash prefixes, never tokens), seed up to 20 links, retire a link by id or 8-char hash prefix, purge expired claims/challenges/rate rows. Expired data is also purged automatically on every request.

## Honest limitations

- **Scale**: single-document state is intentionally simple and correct for an invite exchange (hundreds–thousands of links, modest request rates). On Blob, every mutation is a full-document read+write and concurrent writers retry via CAS — perfect at low traffic, wasteful under heavy concurrency, where Postgres (real lock, same document) or per-entity tables win. The business logic in `lib/core.js` is storage-agnostic to make that migration feasible. Note Blob operations are metered; stats reads skip writes when nothing changed, but each claim/donate/report/challenge is ~1 read + 1 write.
- **Identity is soft**: cookie + IP-hash limits stop casual farming and bot harvesting, but a determined person with many IPs/devices can still claim more than once over time. The 7-day cooldown, PoW cost, and one-link-at-a-time reveal keep the damage small; Turnstile adds another layer if abuse appears.
- **Link validity** is learned from user reports (3 independent failures retire a link), not pre-verified — see the anti-cheating note above. A dead link can waste at most a few claims, each covered by the one-replacement rule.
- **Waitlist emails** only send if Resend is configured; until then addresses queue (encrypted) and the UI tells visitors exactly that.
- Instinct itself is invite-only beta; channel availability (Telegram/app vs WhatsApp) varies by country and the site copy reflects Egypt-first guidance.
