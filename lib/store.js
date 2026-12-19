'use strict';
const { defaultState, MaintenanceError, ApiError } = require('./core');

/*
 * Persistence model
 * -----------------
 * All exchange state lives in one JSON document mutated only through
 * transact(fn), where fn is a synchronous read-modify-write over the whole
 * state. Three adapters implement the same contract:
 *
 *  1. PostgresStore (preferred when DATABASE_URL is set): one JSONB row,
 *     transaction + advisory lock + SELECT ... FOR UPDATE.
 *  2. BlobStore (Vercel Blob, BLOB_READ_WRITE_TOKEN): one PRIVATE blob,
 *     read from origin (useCache:false) with its ETag, written back with
 *     put(..., { ifMatch: etag }) — verified against @vercel/blob@3.0.0
 *     types, which support conditional writes and throw
 *     BlobPreconditionFailedError on a lost race. Bounded CAS retries
 *     re-run fn against fresh state, so claims/donations serialise
 *     atomically at low traffic. First creation is create-only
 *     (allowOverwrite:false), so concurrent creators also race safely.
 *  3. MemoryStore: local dev/tests only. Production fails closed if
 *     neither DATABASE_URL nor a Blob token/store is configured.
 *
 * Invite tokens and waitlist emails inside the state are AES-256-GCM
 * encrypted by lib/core.js before they ever reach this layer, so even the
 * stored document never contains a usable invite link or raw email.
 */

function normalizeState(state) {
  const base = defaultState();
  if (!state || typeof state !== 'object') return base;
  for (const key of Object.keys(base)) {
    if (!Array.isArray(state[key])) state[key] = base[key];
  }
  return state;
}

class MemoryStore {
  constructor() { this.state = defaultState(); }
  async transact(fn) {
    const backup = structuredClone(this.state);
    try {
      return fn(this.state);
    } catch (err) {
      // Deliberate business rejections (ApiError) must keep their side
      // effects: a consumed PoW challenge stays consumed and rate-limit
      // counters keep counting, otherwise both could be replayed forever.
      if (!(err instanceof ApiError)) this.state = backup;
      throw err;
    }
  }
}

class PostgresStore {
  constructor(connectionString) {
    this.connectionString = connectionString;
    this.pool = null;
    this.schemaReady = null;
  }
  getPool() {
    if (!this.pool) {
      // Required lazily so local dev/tests never need the driver installed.
      const { Pool } = require('pg');
      this.pool = new Pool({
        connectionString: this.connectionString,
        max: 3,
        idleTimeoutMillis: 10_000,
        connectionTimeoutMillis: 10_000,
        ssl: /sslmode=require|neon\.tech|supabase\.co/.test(this.connectionString)
          ? { rejectUnauthorized: false }
          : undefined,
      });
    }
    return this.pool;
  }
  async ensureSchema() {
    if (!this.schemaReady) {
      this.schemaReady = this.getPool().query(`
        CREATE TABLE IF NOT EXISTS app_state (
          id INTEGER PRIMARY KEY,
          state JSONB NOT NULL,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )`);
    }
    return this.schemaReady;
  }
  async transact(fn) {
    await this.ensureSchema();
    const client = await this.getPool().connect();
    try {
      await client.query('BEGIN');
      await client.query('SELECT pg_advisory_xact_lock($1)', [727272001]);
      let row = (await client.query('SELECT state FROM app_state WHERE id = $1 FOR UPDATE', [1])).rows[0];
      if (!row) {
        await client.query(
          'INSERT INTO app_state (id, state) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO NOTHING',
          [1, JSON.stringify(defaultState())],
        );
        row = (await client.query('SELECT state FROM app_state WHERE id = $1 FOR UPDATE', [1])).rows[0];
      }
      const state = normalizeState(row.state);
      let result;
      try {
        result = fn(state);
      } catch (err) {
        if (!(err instanceof ApiError)) throw err;
        // Commit deliberate-rejection side effects (consumed challenge,
        // rate counters), then surface the rejection.
        await client.query(
          'UPDATE app_state SET state = $1::jsonb, updated_at = now() WHERE id = $2',
          [JSON.stringify(state), 1],
        );
        await client.query('COMMIT');
        throw err;
      }
      await client.query(
        'UPDATE app_state SET state = $1::jsonb, updated_at = now() WHERE id = $2',
        [JSON.stringify(state), 1],
      );
      await client.query('COMMIT');
      return result;
    } catch (err) {
      if (!(err instanceof ApiError)) {
        try { await client.query('ROLLBACK'); } catch (_) {}
      }
      throw err;
    } finally {
      client.release();
    }
  }
}

class BlobStore {
  constructor(opts = {}) {
    this.token = opts.token || '';
    this.storeId = opts.storeId || '';
    this.pathname = opts.pathname || process.env.BLOB_STATE_PATHNAME || 'instinct-invites/state.json';
    this.client = opts.client || null; // injectable for tests
    this.maxAttempts = opts.maxAttempts || 10;
    this.sleep = opts.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.queue = Promise.resolve(); // in-process serialisation, cuts CAS races
  }
  getClient() {
    if (!this.client) this.client = require('@vercel/blob');
    return this.client;
  }
  authOpts() {
    const opts = {};
    if (this.token) opts.token = this.token;
    if (this.storeId) opts.storeId = this.storeId;
    return opts;
  }
  async readState() {
    const blob = this.getClient();
    const result = await blob.get(this.pathname, {
      access: 'private',
      useCache: false, // origin read: never act on a CDN-cached state
      ...this.authOpts(),
    });
    if (!result || result.statusCode !== 200 || !result.stream) {
      return { state: defaultState(), etag: null };
    }
    const text = await new Response(result.stream).text();
    let parsed;
    try { parsed = JSON.parse(text); } catch (_) {
      throw new MaintenanceError('Stored state is corrupt JSON');
    }
    return { state: normalizeState(parsed), etag: result.blob.etag };
  }
  async writeState(serialized, etag) {
    const blob = this.getClient();
    await blob.put(this.pathname, serialized, {
      access: 'private',
      addRandomSuffix: false,
      contentType: 'application/json',
      cacheControlMaxAge: 60,
      // Existing object: conditional write (implies allowOverwrite).
      // Missing object: create-only, so a concurrent creator wins and
      // this attempt retries against their state instead of clobbering it.
      ...(etag ? { ifMatch: etag } : { allowOverwrite: false }),
      ...this.authOpts(),
    });
  }
  isContention(err) {
    if (!err) return false;
    if (err.name === 'BlobPreconditionFailedError') return true;
    // Create-only race: SDK surfaces "already exists" style errors.
    return /already exists|precondition/i.test(String(err.message || ''));
  }
  async transact(fn) {
    const run = async () => {
      for (let attempt = 1; attempt <= this.maxAttempts; attempt += 1) {
        const { state, etag } = await this.readState();
        const before = JSON.stringify(state);
        let result;
        let pendingError = null;
        try {
          result = fn(state);
        } catch (err) {
          if (!(err instanceof ApiError)) throw err;
          // Deliberate rejection: its side effects (consumed challenge,
          // rate counters) still need to persist — same rule as the
          // Postgres/memory adapters.
          pendingError = err;
        }
        const after = JSON.stringify(state);
        if (after !== before) {
          try {
            await this.writeState(after, etag);
          } catch (err) {
            if (this.isContention(err) && attempt < this.maxAttempts) {
              // Someone else committed first. Re-run fn from scratch on
              // fresh state; fn is a pure state mutation, so this is safe
              // and is what makes concurrent claims serialise correctly.
              await this.sleep(Math.min(25 * attempt, 250) + Math.random() * 50);
              continue;
            }
            if (this.isContention(err)) {
              throw new ApiError(503, 'busy', 'الموقع مشغول لحظيًا بسبب طلبات متزامنة. جرّب تاني بعد ثواني.');
            }
            throw err;
          }
        }
        if (pendingError) throw pendingError;
        return result;
      }
      throw new ApiError(503, 'busy', 'الموقع مشغول لحظيًا. جرّب تاني بعد ثواني.');
    };
    const queued = this.queue.then(run, run);
    // Keep the queue alive without leaking rejections into later calls.
    this.queue = queued.then(() => {}, () => {});
    return queued;
  }
}

let cachedStore = null;
function getStore() {
  if (cachedStore) return cachedStore;
  const databaseUrl = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
  if (databaseUrl) {
    cachedStore = new PostgresStore(databaseUrl);
    return cachedStore;
  }
  const blobToken = process.env.BLOB_READ_WRITE_TOKEN || '';
  const blobStoreId = process.env.BLOB_STORE_ID || '';
  if (blobToken || (process.env.VERCEL && blobStoreId)) {
    cachedStore = new BlobStore({ token: blobToken, storeId: blobStoreId });
    return cachedStore;
  }
  const onVercel = Boolean(process.env.VERCEL);
  const isProd = process.env.NODE_ENV === 'production' || process.env.VERCEL_ENV === 'production';
  if (onVercel || isProd) {
    // Fail closed: in-memory state on serverless would silently lose
    // donated links, claims and the waitlist between invocations.
    throw new MaintenanceError('Neither DATABASE_URL nor BLOB_READ_WRITE_TOKEN is configured');
  }
  console.warn('[instinct-invites] No DATABASE_URL/BLOB_READ_WRITE_TOKEN: using in-memory store (local dev only, data resets on restart).');
  cachedStore = new MemoryStore();
  return cachedStore;
}

module.exports = { MemoryStore, PostgresStore, BlobStore, getStore };
