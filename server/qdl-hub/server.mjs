#!/usr/bin/env node
'use strict';
/**
 * Quark Drive Lite Hub Server (qdl-hub)
 *
 * Pure Node.js >= 24 (built-in node:sqlite + node:crypto, zero external deps).
 *
 * Security model:
 *  - Transport: HTTPS (TLS 1.2/1.3 + HSTS) terminated by Nginx.
 *  - Client -> Server POSTs (/api/v1/telemetry, /api/v1/feedback):
 *      Forward-secret hybrid encryption: Ephemeral X25519 ECDH + SHA-256 KDF + AES-256-GCM
 *      with AAD = "METHOD|PATH|ts|nonce", timestamp replay window (+/- 300s), nonce dedup.
 *  - Server -> Client updates (/api/v1/updates/latest):
 *      Ed25519 signature over "qdl-manifest-v1|" + canonical manifestJson, plus per-file SHA-256.
 *  - Privacy:
 *      Double-layer PII scrubbing (client + server); ZERO raw IP addresses stored in DB;
 *      only daily-rotated anonymous hashes for aggregate active-client counts.
 *  - Admin Console (/admin, /api/admin/*):
 *      scrypt password hash + timingSafeEqual + brute-force lockout + HttpOnly/Secure/SameSite=Strict
 *      HMAC-SHA256 session cookie + explicit CSRF header check on state-changing routes.
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/* ============================================================================
 * 1. Configuration loading (.env + process.env)
 * ============================================================================ */
function loadDotEnv(filePath) {
  if (!fs.existsSync(filePath)) return;
  const raw = fs.readFileSync(filePath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    let val = trimmed.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) process.env[key] = val;
  }
}

loadDotEnv(process.env.QDL_ENV_FILE || path.join(__dirname, '.env'));

function requiredEnv(name) {
  const v = process.env[name];
  if (!v) {
    console.error(`[qdl-hub] Missing required environment variable: ${name}`);
    process.exit(1);
  }
  return v;
}

const CFG = {
  host: process.env.HOST || '127.0.0.1',
  port: Number(process.env.PORT || 18895),
  publicBaseUrl: (process.env.PUBLIC_BASE_URL || 'https://qdl.xiaodianshiuwu.space').replace(/\/+$/, ''),
  serverRegion: process.env.SERVER_REGION || 'Tokyo (JP)',
  dataDir: process.env.DATA_DIR || path.join(__dirname, 'data'),
  releasesDir: process.env.RELEASES_DIR || path.join(__dirname, 'releases'),
  adminUser: process.env.ADMIN_USER || 'admin',
  adminSalt: requiredEnv('ADMIN_PASSWORD_SALT'),
  adminHashHex: requiredEnv('ADMIN_PASSWORD_HASH'),
  sessionSecret: requiredEnv('SESSION_SECRET'),
  dailySaltSecret: requiredEnv('DAILY_SALT_SECRET'),
  secureCookie: process.env.INSECURE_LOCAL_DEV !== '1',
};

const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');

const SERVER_X25519_PRIV = crypto.createPrivateKey({
  key: Buffer.from(requiredEnv('X25519_PRIVATE_KEY_PKCS8_B64'), 'base64'),
  format: 'der',
  type: 'pkcs8',
});
const SERVER_X25519_PUB_RAW = Buffer.from(requiredEnv('X25519_PUBLIC_KEY_RAW_B64'), 'base64');
if (SERVER_X25519_PUB_RAW.length !== 32) {
  throw new Error('X25519_PUBLIC_KEY_RAW_B64 must decode to 32 bytes');
}

const SERVER_ED25519_PRIV = crypto.createPrivateKey({
  key: Buffer.from(requiredEnv('ED25519_PRIVATE_KEY_PKCS8_B64'), 'base64'),
  format: 'der',
  type: 'pkcs8',
});
const SERVER_ED25519_PUB_RAW_B64 = requiredEnv('ED25519_PUBLIC_KEY_RAW_B64');

fs.mkdirSync(CFG.dataDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(CFG.releasesDir, { recursive: true, mode: 0o755 });

/* ============================================================================
 * 2. SQLite database schema & seed
 * ============================================================================ */
const DB_PATH = path.join(CFG.dataDir, 'qdl-hub.db');
const db = new DatabaseSync(DB_PATH);
try { fs.chmodSync(DB_PATH, 0o600); } catch {}

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = NORMAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version TEXT NOT NULL UNIQUE,
    channel TEXT NOT NULL DEFAULT 'beta',
    release_date TEXT NOT NULL,
    changelog TEXT NOT NULL DEFAULT '',
    notice TEXT,
    min_version TEXT,
    assets_json TEXT NOT NULL DEFAULT '{}',
    is_latest INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS telemetry_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at INTEGER NOT NULL,
    day TEXT NOT NULL,
    client_day_hash TEXT NOT NULL,
    app_version TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    event_type TEXT NOT NULL,
    error_code TEXT,
    error_summary TEXT,
    avg_dl_bps INTEGER,
    peak_dl_bps INTEGER,
    avg_ul_bps INTEGER,
    peak_ul_bps INTEGER,
    dl_tasks INTEGER,
    ul_tasks INTEGER,
    retries INTEGER,
    mem_mb INTEGER,
    uptime_sec INTEGER,
    extra_json TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_telemetry_day ON telemetry_events(day);
  CREATE INDEX IF NOT EXISTS idx_telemetry_received ON telemetry_events(received_at DESC);
  CREATE INDEX IF NOT EXISTS idx_telemetry_version ON telemetry_events(app_version);

  CREATE TABLE IF NOT EXISTS transfer_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at INTEGER NOT NULL,
    day TEXT NOT NULL,
    client_day_hash TEXT NOT NULL,
    app_version TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('download', 'upload')),
    outcome TEXT NOT NULL CHECK(outcome IN ('done', 'error', 'canceled')),
    size_bytes INTEGER NOT NULL DEFAULT 0,
    size_bucket TEXT NOT NULL DEFAULT '0',
    transferred_bytes INTEGER NOT NULL DEFAULT 0,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    hash_ms INTEGER NOT NULL DEFAULT 0,
    avg_bps INTEGER NOT NULL DEFAULT 0,
    peak_bps INTEGER NOT NULL DEFAULT 0,
    chunk_size INTEGER NOT NULL DEFAULT 0,
    parallel INTEGER NOT NULL DEFAULT 1,
    concurrency INTEGER NOT NULL DEFAULT 1,
    strategy TEXT NOT NULL DEFAULT 'unknown',
    attempts INTEGER NOT NULL DEFAULT 1,
    part_retries INTEGER NOT NULL DEFAULT 0,
    link_refreshes INTEGER NOT NULL DEFAULT 0,
    rapid_upload INTEGER NOT NULL DEFAULT 0,
    resumed INTEGER NOT NULL DEFAULT 0,
    rate_limited INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    http_status INTEGER,
    stage TEXT
  );

  CREATE INDEX IF NOT EXISTS idx_ts_received ON transfer_samples(received_at DESC);
  CREATE INDEX IF NOT EXISTS idx_ts_day_kind ON transfer_samples(day, kind);
  CREATE INDEX IF NOT EXISTS idx_ts_version_os ON transfer_samples(app_version, os);
  CREATE INDEX IF NOT EXISTS idx_ts_error ON transfer_samples(error_code);

  CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    app_version TEXT NOT NULL,
    os TEXT NOT NULL,
    arch TEXT NOT NULL,
    category TEXT NOT NULL,
    message TEXT NOT NULL,
    contact TEXT,
    logs_json TEXT,
    admin_note TEXT,
    client_token_hash TEXT
  );

  CREATE TABLE IF NOT EXISTS feedback_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    feedback_id INTEGER NOT NULL REFERENCES feedback(id) ON DELETE CASCADE,
    sender TEXT NOT NULL CHECK(sender IN ('user', 'admin')),
    message TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback(created_at DESC);
  CREATE INDEX IF NOT EXISTS idx_feedback_status ON feedback(status);
  CREATE INDEX IF NOT EXISTS idx_fb_msg_feedback ON feedback_messages(feedback_id, id ASC);
`);

// Online non-destructive schema migration for existing v1.0.0/v1.0.1 databases
const telCols = new Set(db.prepare('PRAGMA table_info(telemetry_events)').all().map((c) => c.name));
if (!telCols.has('peak_ul_bps')) {
  db.exec('ALTER TABLE telemetry_events ADD COLUMN peak_ul_bps INTEGER');
}
const fbCols = new Set(db.prepare('PRAGMA table_info(feedback)').all().map((c) => c.name));
if (!fbCols.has('client_token_hash')) {
  db.exec('ALTER TABLE feedback ADD COLUMN client_token_hash TEXT');
}
if (!fbCols.has('updated_at')) {
  db.exec('ALTER TABLE feedback ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0');
}
db.exec('UPDATE feedback SET updated_at = created_at WHERE updated_at = 0 OR updated_at IS NULL');
db.exec('CREATE INDEX IF NOT EXISTS idx_feedback_token ON feedback(client_token_hash)');
db.exec('CREATE INDEX IF NOT EXISTS idx_feedback_updated ON feedback(updated_at DESC, id DESC)');

// Ensure at least one initial release manifest exists so clients receive a signed manifest right away.
const releaseCount = db.prepare('SELECT COUNT(*) AS c FROM releases').get().c;
if (releaseCount === 0) {
  const now = Date.now();
  const today = new Date().toISOString().slice(0, 10);
  db.prepare(`
    INSERT INTO releases (version, channel, release_date, changelog, notice, assets_json, is_latest, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)
  `).run(
    '1.0.0',
    'stable',
    today,
    [
      '• 全新 Tauri 2 + Rust 轻量引擎：大幅降低内存与安装包体积，下载/上传自研引擎重构提速',
      '• 修复深层目录面包屑导航问题：根目录常驻 + 中间层级折叠菜单 + 鼠标滚轮/箭头横向滚动',
      '• 文件列表智能自动刷新（60 秒静默刷新，传输完成按队列规模自动刷新）',
      '• 子工具栏实时传输进度胶囊、下载目录支持按文件指定或默认目录、解除并发数硬上限并加入阈值提示',
      '• 新增可选的作者服务器连接（在线更新直链下载、匿名脱敏性能日志、应用内反馈）'
    ].join('\n'),
    null,
    '{}',
    now,
    now
  );
}

/* ============================================================================
 * 3. Cryptography: X25519 + AES-256-GCM decrypt & Ed25519 manifest signing
 * ============================================================================ */
const seenNonces = new Map(); // nonce -> expiresAtMs
setInterval(() => {
  const now = Date.now();
  for (const [k, exp] of seenNonces) {
    if (exp <= now) seenNonces.delete(k);
  }
}, 60_000).unref();

function decryptEnvelope(envelope, method, pathname) {
  if (!envelope || typeof envelope !== 'object') {
    throw Object.assign(new Error('Invalid envelope'), { status: 400 });
  }
  if (envelope.v !== 1) {
    throw Object.assign(new Error('Unsupported envelope version'), { status: 400 });
  }
  const ts = Number(envelope.ts);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) {
    throw Object.assign(new Error('Request timestamp expired or skewed'), { status: 401 });
  }
  const nonce = String(envelope.nonce || '');
  if (!/^[a-f0-9]{16,64}$/i.test(nonce)) {
    throw Object.assign(new Error('Invalid nonce'), { status: 400 });
  }
  const nonceKey = `${pathname}:${nonce}`;
  if (seenNonces.has(nonceKey)) {
    throw Object.assign(new Error('Replayed nonce rejected'), { status: 409 });
  }

  const epkRaw = Buffer.from(String(envelope.epk || ''), 'base64');
  const iv = Buffer.from(String(envelope.iv || ''), 'base64');
  const ctWithTag = Buffer.from(String(envelope.ct || ''), 'base64');
  if (epkRaw.length !== 32 || iv.length !== 12 || ctWithTag.length < 17) {
    throw Object.assign(new Error('Malformed encrypted envelope'), { status: 400 });
  }

  let clientPub;
  try {
    clientPub = crypto.createPublicKey({
      key: Buffer.concat([X25519_SPKI_PREFIX, epkRaw]),
      format: 'der',
      type: 'spki',
    });
  } catch {
    throw Object.assign(new Error('Invalid ephemeral public key'), { status: 400 });
  }

  const sharedSecret = crypto.diffieHellman({
    privateKey: SERVER_X25519_PRIV,
    publicKey: clientPub,
  });

  // Deterministic KDF shared with Rust client:
  // SHA-256("qdl-hub-v1|aes-256-gcm|" || shared_secret || epk_raw || server_pub_raw || "|" || ts || "|" || nonce)
  const kdf = crypto.createHash('sha256');
  kdf.update('qdl-hub-v1|aes-256-gcm|');
  kdf.update(sharedSecret);
  kdf.update(epkRaw);
  kdf.update(SERVER_X25519_PUB_RAW);
  kdf.update(`|${ts}|${nonce}`);
  const aesKey = kdf.digest();

  const ciphertext = ctWithTag.subarray(0, ctWithTag.length - 16);
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const aad = Buffer.from(`${method}|${pathname}|${ts}|${nonce}`, 'utf8');

  let plain;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    throw Object.assign(new Error('Envelope decryption or authentication failed'), { status: 401 });
  }

  // Record nonce ONLY after AEAD authentication succeeds (prevents unauthenticated nonce-cache flooding).
  if (seenNonces.size >= 50_000) {
    const now = Date.now();
    for (const [k, exp] of seenNonces) {
      if (exp <= now || seenNonces.size > 40_000) seenNonces.delete(k);
    }
  }
  seenNonces.set(nonceKey, Date.now() + 360_000);

  try {
    return JSON.parse(plain);
  } catch {
    throw Object.assign(new Error('Decrypted payload is not valid JSON'), { status: 400 });
  }
}

function buildSignedManifest(row) {
  let assets = {};
  try {
    assets = JSON.parse(row.assets_json || '{}') || {};
  } catch {
    assets = {};
  }
  // Canonical sorted-key object so client verification is deterministic
  const manifestObj = {
    assets,
    channel: row.channel || 'beta',
    changelog: row.changelog || '',
    minVersion: row.min_version || null,
    notice: row.notice || null,
    releaseDate: row.release_date || '',
    version: row.version || '0.0.0',
  };
  const manifestJson = JSON.stringify(manifestObj);
  const signature = crypto
    .sign(null, Buffer.from(`qdl-manifest-v1|${manifestJson}`, 'utf8'), SERVER_ED25519_PRIV)
    .toString('base64');
  return {
    ok: true,
    manifest: manifestObj,
    manifestJson,
    signature,
    signedAt: Math.floor(Date.now() / 1000),
    serverRegion: CFG.serverRegion,
    publicKeys: {
      ed25519: SERVER_ED25519_PUB_RAW_B64,
    },
  };
}

/* ============================================================================
 * 4. Server-side second-layer PII scrubbing & rate limiting
 * ============================================================================ */
function scrubString(input, maxLen = 2000) {
  if (input == null) return '';
  let s = String(input);
  if (s.length > maxLen) s = s.slice(0, maxLen) + '…';
  // Scrub full Cookie / Authorization header lines
  s = s.replace(/\b(set-cookie|cookie)\s*:[^\r\n]*/gi, '$1: [REDACTED_COOKIE]');
  s = s.replace(/\bauthorization\s*:[^\r\n]*/gi, 'Authorization: [REDACTED_TOKEN]');
  // Scrub cookies / tokens / JSON secrets / signed query params / home paths / IPv4 & IPv6
  s = s.replace(/(?:__pus|__puus|__kp|__kps|__ktd|__uid|ctoken|b-user-id)\s*=\s*[^;\s,'"&]+/gi, '[REDACTED_COOKIE]');
  s = s.replace(/\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED_TOKEN]');
  s = s.replace(/\bsk-[A-Za-z0-9_-]{12,}/g, '[REDACTED_API_KEY]');
  s = s.replace(/([?&;](?:auth_key|token|sign|signature|cookie|key|secret|password|expires|ossaccesskeyid|st|kps|ktd)=)[^&\s;]+/gi, '$1[REDACTED]');
  s = s.replace(/("(?:token|cookie|cookies|password|secret|apikey|api_key|authorization|clienttoken)"\s*:\s*")[^"]*(")/gi, '$1[REDACTED]$2');
  s = s.replace(/(?:\/Users\/|\/home\/)[^\s'"\\,)\]>]+/gi, '/[USER_HOME]/[REDACTED_PATH]');
  s = s.replace(/[A-Za-z]:[\\/]Users[\\/][^\t\r\n'",)\]>]+/gi, 'C:\\[USER_HOME]\\[REDACTED_PATH]');
  s = s.replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[REDACTED_IP]');
  s = s.replace(/\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b/gi, (m) => (m.length >= 6 && m.includes(':') ? '[REDACTED_IP]' : m));
  return s;
}

function scrubDiagMeta(meta) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return undefined;
  const out = {};
  let n = 0;
  for (const [k, v] of Object.entries(meta)) {
    if (n >= 24 || k.length > 40) break;
    if (v === null || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) {
      out[k] = v;
      n++;
    } else if (typeof v === 'string') {
      out[k] = scrubString(v, 80);
      n++;
    }
  }
  return n > 0 ? out : undefined;
}

function scrubLogs(logs) {
  if (!Array.isArray(logs)) return [];
  return logs.slice(-200).map((entry) => {
    if (!entry || typeof entry !== 'object') return { ts: 0, level: 'info', category: 'app', msg: scrubString(entry, 300) };
    const rec = {
      ts: Number(entry.ts) || 0,
      level: ['error', 'warn', 'info'].includes(String(entry.level)) ? String(entry.level) : 'info',
      category: scrubString(entry.category || 'app', 32),
      msg: scrubString(entry.msg || '', 400),
    };
    if (entry.code) rec.code = scrubString(entry.code, 64);
    const httpStatus = clampInt(entry.httpStatus, 100, 599);
    if (httpStatus) rec.httpStatus = httpStatus;
    const bizCode = clampInt(entry.bizCode, -1_000_000_000, 1_000_000_000);
    if (bizCode !== null) rec.bizCode = bizCode;
    const durationMs = clampInt(entry.durationMs, 0, 86_400_000);
    if (durationMs !== null) rec.durationMs = durationMs;
    const count = clampInt(entry.count, 2, 100_000);
    if (count) rec.count = count;
    const meta = scrubDiagMeta(entry.meta);
    if (meta) rec.meta = meta;
    return rec;
  });
}

function sanitizeCodeToken(raw, maxLen = 48) {
  if (typeof raw !== 'string') return null;
  const t = raw.trim();
  if (!t || t.length > maxLen || !/^[A-Za-z0-9_-]+$/.test(t)) return null;
  return t;
}

function bucketForSize(bytes) {
  const m = 1024 * 1024;
  const g = 1024 * m;
  if (bytes <= 0) return '0';
  if (bytes < m) return '<1M';
  if (bytes < 10 * m) return '1M-10M';
  if (bytes < 100 * m) return '10M-100M';
  if (bytes < g) return '100M-1G';
  if (bytes < 10 * g) return '1G-10G';
  return '>10G';
}

const VALID_BUCKETS = new Set(['0', '<1M', '1M-10M', '10M-100M', '100M-1G', '1G-10G', '>10G']);

function sanitizeTransferSample(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const kind = raw.kind === 'download' || raw.kind === 'upload' ? raw.kind : null;
  if (!kind) return null;
  const outcome = ['done', 'error', 'canceled'].includes(raw.outcome) ? raw.outcome : 'error';
  const sizeBytes = clampInt(raw.sizeBytes, 0, 10_000_000_000_000) ?? 0;
  const sizeBucket = VALID_BUCKETS.has(raw.sizeBucket) ? raw.sizeBucket : bucketForSize(sizeBytes);
  const transferredBytes = clampInt(raw.transferredBytes, 0, 10_000_000_000_000) ?? 0;
  const durationMs = clampInt(raw.durationMs, 0, 86_400_000) ?? 0;
  const hashMs = clampInt(raw.hashMs, 0, 86_400_000) ?? 0;
  const avgBps = clampInt(raw.avgBps, 0, 10_000_000_000)
    ?? (durationMs > 0 ? Math.min(10_000_000_000, Math.round((transferredBytes * 1000) / durationMs)) : 0);
  const peakBps = Math.max(avgBps, clampInt(raw.peakBps, 0, 10_000_000_000) ?? 0);
  const chunkSize = clampInt(raw.chunkSize, 0, 128 * 1024 * 1024) ?? 0;
  const parallel = clampInt(raw.parallel, 1, 256) ?? 1;
  const concurrency = clampInt(raw.concurrency, 1, 64) ?? 1;
  const strategy = sanitizeCodeToken(raw.strategy, 32) || 'unknown';
  const attempts = clampInt(raw.attempts, 1, 1000) ?? 1;
  const partRetries = clampInt(raw.partRetries, 0, 10_000) ?? 0;
  const linkRefreshes = clampInt(raw.linkRefreshes, 0, 10_000) ?? 0;
  const rapidUpload = raw.rapidUpload ? 1 : 0;
  const resumed = raw.resumed ? 1 : 0;
  const rateLimited = raw.rateLimited ? 1 : 0;
  const errorCode = sanitizeCodeToken(raw.errorCode, 48);
  const httpStatus = clampInt(raw.httpStatus, 100, 599);
  const stage = sanitizeCodeToken(raw.stage, 32);
  return {
    kind, outcome, sizeBytes, sizeBucket, transferredBytes, durationMs, hashMs,
    avgBps, peakBps, chunkSize, parallel, concurrency, strategy, attempts,
    partRetries, linkRefreshes, rapidUpload, resumed, rateLimited,
    errorCode, httpStatus, stage,
  };
}

function makeDailyClientHash(clientHint) {
  const day = new Date().toISOString().slice(0, 10);
  const seed = `${day}|${String(clientHint || crypto.randomBytes(8).toString('hex')).slice(0, 64)}`;
  return crypto.createHmac('sha256', CFG.dailySaltSecret).update(seed).digest('hex').slice(0, 24);
}

function hashFeedbackToken(rawToken) {
  if (typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(trimmed)) return null;
  return crypto.createHash('sha256').update(`qdl-fb-token-v1|${trimmed}`).digest('hex');
}

function enrichFeedbackRows(rows, { includeAdminFields = false } = {}) {
  if (!rows || !rows.length) return [];
  const ids = rows.map((r) => Number(r.id)).filter((n) => Number.isInteger(n) && n > 0);
  const msgMap = new Map();
  if (ids.length) {
    const placeholders = ids.map(() => '?').join(',');
    const msgRows = db
      .prepare(`SELECT id, feedback_id, sender, message, created_at FROM feedback_messages WHERE feedback_id IN (${placeholders}) ORDER BY id ASC`)
      .all(...ids);
    for (const m of msgRows) {
      let arr = msgMap.get(m.feedback_id);
      if (!arr) {
        arr = [];
        msgMap.set(m.feedback_id, arr);
      }
      arr.push({
        id: m.id,
        sender: m.sender,
        message: m.message,
        createdAt: m.created_at,
      });
    }
  }
  return rows.map((r) => {
    const messages = msgMap.get(r.id) || [];
    const hasAdminReply = messages.some((m) => m.sender === 'admin') || !!(r.admin_note && String(r.admin_note).trim());
    const lastSender = messages.length ? messages[messages.length - 1].sender : 'user';
    const updatedAt = r.updated_at || r.created_at;
    if (includeAdminFields) {
      let logCount = 0;
      let errorLogCount = 0;
      if (r.logs_json) {
        try {
          const parsed = JSON.parse(r.logs_json);
          if (Array.isArray(parsed)) {
            logCount = parsed.length;
            errorLogCount = parsed.filter((x) => x && x.level === 'error').length;
          }
        } catch {}
      }
      return {
        id: r.id,
        created_at: r.created_at,
        updated_at: updatedAt,
        status: r.status,
        app_version: r.app_version,
        os: r.os,
        arch: r.arch,
        category: r.category,
        message: r.message,
        contact: r.contact,
        has_logs: !!r.logs_json,
        log_count: logCount,
        error_log_count: errorLogCount,
        admin_note: r.admin_note,
        has_client_token: !!r.client_token_hash,
        has_admin_reply: hasAdminReply,
        last_sender: lastSender,
        reply_count: messages.length,
        messages,
      };
    }
    return {
      id: r.id,
      createdAt: r.created_at,
      updatedAt,
      status: r.status,
      appVersion: r.app_version,
      category: r.category,
      message: r.message,
      adminNote: r.admin_note || null,
      hasAdminReply,
      lastSender,
      replyCount: messages.length,
      messages,
    };
  });
}

// Lightweight in-memory sliding-window rate limiter (IP kept ONLY in transient RAM map, never persisted)
const rateBuckets = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [k, b] of rateBuckets) {
    if (b.resetAt <= now) rateBuckets.delete(k);
  }
}, 60_000).unref();

function getClientIp(req) {
  const peer = req.socket?.remoteAddress || 'unknown';
  const isLoopback = peer === '127.0.0.1' || peer === '::1' || peer === '::ffff:127.0.0.1';
  if (isLoopback) {
    const xri = req.headers['x-real-ip'];
    if (typeof xri === 'string' && xri.trim()) return xri.trim();
  }
  return peer;
}

function checkRateLimit(bucketName, ip, maxHits, windowMs) {
  const key = `${bucketName}:${ip}`;
  const now = Date.now();
  if (rateBuckets.size >= 50_000) {
    for (const [k, b] of rateBuckets) {
      if (b.resetAt <= now || rateBuckets.size > 40_000) rateBuckets.delete(k);
    }
  }
  let rec = rateBuckets.get(key);
  if (!rec || rec.resetAt <= now) {
    rec = { count: 0, resetAt: now + windowMs };
    rateBuckets.set(key, rec);
  }
  rec.count += 1;
  return rec.count <= maxHits;
}

/* ============================================================================
 * 5. Admin Auth (async scrypt + HMAC cookie + brute-force lockout + CSRF check)
 * ============================================================================ */
const loginFailures = new Map(); // ip -> { count, lockedUntil, lastAttemptAt }
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of loginFailures) {
    if ((v.lockedUntil && v.lockedUntil <= now) || now - (v.lastAttemptAt || 0) > 3600_000) {
      loginFailures.delete(k);
    }
  }
}, 5 * 60_000).unref();
const SESSION_COOKIE_NAME = 'qdl_admin_sid';
const SESSION_TTL_SEC = 12 * 3600;

function verifyPasswordAsync(password) {
  return new Promise((resolve) => {
    crypto.scrypt(String(password || ''), CFG.adminSalt, 64, { N: 16384, r: 8, p: 1 }, (err, derived) => {
      if (err) return resolve(false);
      const expected = Buffer.from(CFG.adminHashHex, 'hex');
      if (derived.length !== expected.length) return resolve(false);
      resolve(crypto.timingSafeEqual(derived, expected));
    });
  });
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

function signSessionToken(user) {
  const exp = Math.floor(Date.now() / 1000) + SESSION_TTL_SEC;
  const nonce = crypto.randomBytes(12).toString('hex');
  const payload = Buffer.from(JSON.stringify({ u: user, exp, n: nonce })).toString('base64url');
  const sig = crypto.createHmac('sha256', CFG.sessionSecret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionCookie(req) {
  const raw = req.headers.cookie || '';
  let token = '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    if (part.slice(0, idx).trim() === SESSION_COOKIE_NAME) {
      token = part.slice(idx + 1).trim();
      break;
    }
  }
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', CFG.sessionSecret).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(expectedSig);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch {
    return null;
  }
}

function requireAdmin(req, res, requireCsrfHeader = false) {
  const sess = verifySessionCookie(req);
  if (!sess) {
    sendJson(res, 401, { ok: false, error: 'Unauthorized' });
    return null;
  }
  if (requireCsrfHeader && req.headers['x-qdl-admin'] !== '1') {
    sendJson(res, 403, { ok: false, error: 'Missing CSRF guard header' });
    return null;
  }
  return sess;
}

/* ============================================================================
 * 6. HTTP helpers
 * ============================================================================ */
function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        req.destroy();
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolve(text ? JSON.parse(text) : {});
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function safeDownloadFilename(name) {
  if (!name || typeof name !== 'string') return null;
  const base = path.basename(name);
  if (base !== name || !/^[A-Za-z0-9._-]{1,128}$/.test(base) || base.startsWith('.')) return null;
  return base;
}

function clampInt(v, min, max) {
  if (v == null || v === '') return null;
  const n = Math.round(Number(v));
  if (!Number.isFinite(n)) return null;
  return Math.max(min, Math.min(max, n));
}

/* ============================================================================
 * 7. Route handlers
 * ============================================================================ */
const ADMIN_HTML_PATH = path.join(__dirname, 'public', 'admin.html');

async function handleRequest(req, res) {
  const url = new URL(req.url || '/', 'http://localhost');
  const pathname = url.pathname;
  const method = (req.method || 'GET').toUpperCase();
  const ip = getClientIp(req);

  // Common defensive headers
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  try {
    // ── Public Client API v1 ─────────────────────────────────────────────────
    if ((method === 'GET' || method === 'HEAD') && pathname === '/api/v1/health') {
      return sendJson(res, 200, {
        ok: true,
        service: 'qdl-hub',
        protocol: 1,
        serverRegion: CFG.serverRegion,
        time: Math.floor(Date.now() / 1000),
      });
    }

    if (method === 'GET' && pathname === '/api/v1/updates/latest') {
      if (!checkRateLimit('updates', ip, 60, 60_000)) {
        return sendJson(res, 429, { ok: false, error: 'Too many requests' });
      }
      const row = db.prepare('SELECT * FROM releases WHERE is_latest = 1 ORDER BY id DESC LIMIT 1').get()
        || db.prepare('SELECT * FROM releases ORDER BY id DESC LIMIT 1').get();
      if (!row) {
        return sendJson(res, 404, { ok: false, error: 'No release published yet' });
      }
      return sendJson(res, 200, buildSignedManifest(row));
    }

    if (method === 'POST' && pathname === '/api/v1/telemetry') {
      if (!checkRateLimit('telemetry', ip, 30, 60_000)) {
        return sendJson(res, 429, { ok: false, error: 'Too many requests' });
      }
      const env = await readJsonBody(req, 128 * 1024);
      const data = decryptEnvelope(env, method, pathname);

      const appVersion = scrubString(data.appVersion || 'unknown', 40);
      const osName = scrubString(data.os || 'unknown', 24);
      const arch = scrubString(data.arch || 'unknown', 24);
      const eventType = scrubString(data.eventType || 'heartbeat', 32);
      const now = Date.now();
      const day = new Date(now).toISOString().slice(0, 10);
      const clientDayHash = makeDailyClientHash(data.clientHash || data.installSalt);

      const errorCode = data.errorCode ? scrubString(data.errorCode, 64) : null;
      const errorSummary = data.errorSummary ? scrubString(data.errorSummary, 300) : null;
      const avgDlBps = clampInt(data.avgDlBps, 0, 10_000_000_000);
      const peakDlBps = clampInt(data.peakDlBps, 0, 10_000_000_000);
      const avgUlBps = clampInt(data.avgUlBps, 0, 10_000_000_000);
      const peakUlBps = clampInt(data.peakUlBps, 0, 10_000_000_000);
      const dlTasks = clampInt(data.dlTasks, 0, 1_000_000);
      const ulTasks = clampInt(data.ulTasks, 0, 1_000_000);
      const retries = clampInt(data.retries, 0, 1_000_000);
      const memMb = clampInt(data.memMb, 0, 262_144);
      const uptimeSec = clampInt(data.uptimeSec, 0, 100_000_000);
      const extraLogs = Array.isArray(data.recentEvents) ? JSON.stringify(scrubLogs(data.recentEvents).slice(-30)) : null;
      const samples = Array.isArray(data.transferSamples)
        ? data.transferSamples.slice(0, 50).map(sanitizeTransferSample).filter(Boolean)
        : [];

      let insId = 0;
      db.exec('BEGIN');
      try {
        const ins = db.prepare(`
          INSERT INTO telemetry_events (
            received_at, day, client_day_hash, app_version, os, arch, event_type,
            error_code, error_summary, avg_dl_bps, peak_dl_bps, avg_ul_bps, peak_ul_bps,
            dl_tasks, ul_tasks, retries, mem_mb, uptime_sec, extra_json
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          now, day, clientDayHash, appVersion, osName, arch, eventType,
          errorCode, errorSummary, avgDlBps, peakDlBps, avgUlBps, peakUlBps,
          dlTasks, ulTasks, retries, memMb, uptimeSec, extraLogs
        );
        insId = Number(ins.lastInsertRowid);

        if (samples.length) {
          const stmt = db.prepare(`
            INSERT INTO transfer_samples (
              received_at, day, client_day_hash, app_version, os, arch,
              kind, outcome, size_bytes, size_bucket, transferred_bytes, duration_ms, hash_ms,
              avg_bps, peak_bps, chunk_size, parallel, concurrency, strategy,
              attempts, part_retries, link_refreshes, rapid_upload, resumed, rate_limited,
              error_code, http_status, stage
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `);
          for (const s of samples) {
            stmt.run(
              now, day, clientDayHash, appVersion, osName, arch,
              s.kind, s.outcome, s.sizeBytes, s.sizeBucket, s.transferredBytes, s.durationMs, s.hashMs,
              s.avgBps, s.peakBps, s.chunkSize, s.parallel, s.concurrency, s.strategy,
              s.attempts, s.partRetries, s.linkRefreshes, s.rapidUpload, s.resumed, s.rateLimited,
              s.errorCode, s.httpStatus, s.stage
            );
          }
        }
        db.exec('COMMIT');
      } catch (e) {
        try { db.exec('ROLLBACK'); } catch {}
        throw e;
      }

      // Fast index-backed retention pruning
      if (insId % 100 === 0) {
        const cut = db.prepare('SELECT id FROM telemetry_events ORDER BY id DESC LIMIT 1 OFFSET 50000').get();
        if (cut?.id) db.prepare('DELETE FROM telemetry_events WHERE id < ?').run(cut.id);
        const cutTs = db.prepare('SELECT id FROM transfer_samples ORDER BY id DESC LIMIT 1 OFFSET 200000').get();
        if (cutTs?.id) db.prepare('DELETE FROM transfer_samples WHERE id < ?').run(cutTs.id);
      }

      return sendJson(res, 200, { ok: true, accepted: true, samplesAccepted: samples.length });
    }

    if (method === 'POST' && pathname === '/api/v1/feedback') {
      if (!checkRateLimit('feedback', ip, 6, 60_000)) {
        return sendJson(res, 429, { ok: false, error: 'Too many feedback submissions, please wait a moment' });
      }
      const env = await readJsonBody(req, 128 * 1024);
      const data = decryptEnvelope(env, method, pathname);

      const message = scrubString(data.message || '', 4000).trim();
      if (message.length < 2) {
        return sendJson(res, 400, { ok: false, error: 'Feedback message is too short' });
      }
      const allowedCategories = new Set(['bug', 'feature', 'performance', 'ui', 'other']);
      const category = allowedCategories.has(String(data.category)) ? String(data.category) : 'other';
      const contact = data.contact ? scrubString(data.contact, 120).trim() : null;
      const appVersion = scrubString(data.appVersion || 'unknown', 40);
      const osName = scrubString(data.os || 'unknown', 24);
      const arch = scrubString(data.arch || 'unknown', 24);
      const logsJson = data.includeLogs && Array.isArray(data.logs)
        ? JSON.stringify(scrubLogs(data.logs))
        : null;
      const clientTokenHash = hashFeedbackToken(data.clientToken);
      const now = Date.now();

      const info = db.prepare(`
        INSERT INTO feedback (created_at, updated_at, status, app_version, os, arch, category, message, contact, logs_json, client_token_hash)
        VALUES (?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(now, now, appVersion, osName, arch, category, message, contact, logsJson, clientTokenHash);

      return sendJson(res, 200, { ok: true, id: Number(info.lastInsertRowid), status: 'open', createdAt: now });
    }

    if (method === 'POST' && pathname === '/api/v1/feedback/mine') {
      if (!checkRateLimit('feedback_mine', ip, 30, 60_000)) {
        return sendJson(res, 429, { ok: false, error: 'Too many requests, please wait a moment' });
      }
      const env = await readJsonBody(req, 16 * 1024);
      const data = decryptEnvelope(env, method, pathname);
      const clientTokenHash = hashFeedbackToken(data.clientToken);
      if (!clientTokenHash) {
        return sendJson(res, 400, { ok: false, error: 'Invalid client feedback token' });
      }
      const rows = db
        .prepare('SELECT * FROM feedback WHERE client_token_hash = ? ORDER BY updated_at DESC, id DESC LIMIT 50')
        .all(clientTokenHash);
      return sendJson(res, 200, { ok: true, items: enrichFeedbackRows(rows, { includeAdminFields: false }) });
    }

    if (method === 'POST' && pathname === '/api/v1/feedback/reply') {
      if (!checkRateLimit('feedback_reply', ip, 12, 60_000)) {
        return sendJson(res, 429, { ok: false, error: 'Too many replies, please wait a moment' });
      }
      const env = await readJsonBody(req, 32 * 1024);
      const data = decryptEnvelope(env, method, pathname);
      const clientTokenHash = hashFeedbackToken(data.clientToken);
      if (!clientTokenHash) {
        return sendJson(res, 400, { ok: false, error: 'Invalid client feedback token' });
      }
      const feedbackId = clampInt(data.feedbackId, 1, 1_000_000_000);
      if (!feedbackId) {
        return sendJson(res, 400, { ok: false, error: 'Invalid feedbackId' });
      }
      const message = scrubString(data.message || '', 2000).trim();
      if (message.length < 1) {
        return sendJson(res, 400, { ok: false, error: 'Reply message cannot be empty' });
      }
      const fb = db.prepare('SELECT id, status, client_token_hash FROM feedback WHERE id = ?').get(feedbackId);
      if (!fb || !fb.client_token_hash || !timingSafeHexEqual(fb.client_token_hash, clientTokenHash)) {
        return sendJson(res, 404, { ok: false, error: 'Feedback not found' });
      }
      if (fb.status === 'archived') {
        return sendJson(res, 400, { ok: false, error: '该反馈已归档，如需继续沟通请提交新的反馈' });
      }
      const now = Date.now();
      let replyId = 0;
      db.exec('BEGIN');
      try {
        const ins = db.prepare(`
          INSERT INTO feedback_messages (feedback_id, sender, message, created_at)
          VALUES (?, 'user', ?, ?)
        `).run(feedbackId, message, now);
        replyId = Number(ins.lastInsertRowid);
        db.prepare('UPDATE feedback SET updated_at = ? WHERE id = ?').run(now, feedbackId);
        db.exec('COMMIT');
      } catch (e) {
        try { db.exec('ROLLBACK'); } catch {}
        throw e;
      }
      return sendJson(res, 200, {
        ok: true,
        reply: {
          id: replyId,
          sender: 'user',
          message,
          createdAt: now,
        },
        updatedAt: now,
      });
    }

    // ── Direct Release Package Downloads (with Range support) ────────────────
    if ((method === 'GET' || method === 'HEAD') && pathname.startsWith('/downloads/')) {
      let rawName;
      try {
        rawName = decodeURIComponent(pathname.slice('/downloads/'.length));
      } catch {
        return sendJson(res, 400, { ok: false, error: 'Malformed filename encoding' });
      }
      const safeName = safeDownloadFilename(rawName);
      if (!safeName) return sendJson(res, 400, { ok: false, error: 'Invalid filename' });
      const filePath = path.join(CFG.releasesDir, safeName);
      let stat;
      try {
        stat = fs.statSync(filePath);
      } catch {
        return sendJson(res, 404, { ok: false, error: 'File not found' });
      }
      if (!stat.isFile()) return sendJson(res, 404, { ok: false, error: 'File not found' });

      const total = stat.size;
      const range = req.headers.range;
      const baseHeaders = {
        'Content-Type': 'application/octet-stream',
        'Content-Disposition': `attachment; filename="${safeName}"`,
        'Accept-Ranges': 'bytes',
        'Cache-Control': 'public, max-age=86400',
        'X-Content-Type-Options': 'nosniff',
      };

      const streamFile = (opts) => {
        const s = fs.createReadStream(filePath, opts);
        s.on('error', () => {
          if (!res.headersSent) res.writeHead(500);
          res.destroy();
        });
        s.pipe(res);
      };

      if (range && /^bytes=\d*-\d*$/.test(range)) {
        const [startStr, endStr] = range.slice(6).split('-');
        let start;
        let end;
        if (!startStr && endStr) {
          // Suffix range: bytes=-N
          const suffix = parseInt(endStr, 10);
          if (!Number.isFinite(suffix) || suffix <= 0) {
            res.writeHead(416, { 'Content-Range': `bytes */${total}` });
            return res.end();
          }
          start = Math.max(0, total - suffix);
          end = total - 1;
        } else {
          start = startStr ? parseInt(startStr, 10) : 0;
          end = endStr ? Math.min(parseInt(endStr, 10), total - 1) : total - 1;
        }
        if (start >= total || start > end || start < 0) {
          res.writeHead(416, { 'Content-Range': `bytes */${total}` });
          return res.end();
        }
        res.writeHead(206, {
          ...baseHeaders,
          'Content-Range': `bytes ${start}-${end}/${total}`,
          'Content-Length': end - start + 1,
        });
        if (method === 'HEAD') return res.end();
        return streamFile({ start, end });
      }

      res.writeHead(200, { ...baseHeaders, 'Content-Length': total });
      if (method === 'HEAD') return res.end();
      return streamFile();
    }

    // ── Admin Console Page ───────────────────────────────────────────────────
    if ((method === 'GET' || method === 'HEAD') && (pathname === '/' || pathname === '/admin' || pathname === '/admin/')) {
      if (pathname === '/') {
        res.writeHead(302, { Location: '/admin' });
        return res.end();
      }
      const html = fs.readFileSync(ADMIN_HTML_PATH, 'utf8');
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        'Content-Length': Buffer.byteLength(html),
      });
      return method === 'HEAD' ? res.end() : res.end(html);
    }

    // ── Admin Auth APIs ──────────────────────────────────────────────────────
    if (method === 'POST' && pathname === '/api/admin/login') {
      if (!checkRateLimit('admin_login', ip, 20, 60_000)) {
        return sendJson(res, 429, { ok: false, error: 'Too many login requests' });
      }
      const now = Date.now();
      let fail = loginFailures.get(ip);
      if (fail && fail.lockedUntil > now) {
        return sendJson(res, 429, { ok: false, error: 'Too many failed attempts; locked for 15 minutes' });
      }
      if (fail && fail.lockedUntil && fail.lockedUntil <= now) {
        loginFailures.delete(ip);
        fail = null;
      }
      const body = await readJsonBody(req, 4096);
      const userOk = String(body.username || '') === CFG.adminUser;
      const passOk = await verifyPasswordAsync(body.password || '');
      if (!userOk || !passOk) {
        const nextCount = (fail?.count || 0) + 1;
        if (loginFailures.size >= 10_000) loginFailures.clear();
        loginFailures.set(ip, {
          count: nextCount,
          lockedUntil: nextCount >= 5 ? now + 15 * 60_000 : 0,
          lastAttemptAt: now,
        });
        return sendJson(res, 401, { ok: false, error: '用户名或密码错误' });
      }
      loginFailures.delete(ip);
      const token = signSessionToken(CFG.adminUser);
      const cookieParts = [
        `${SESSION_COOKIE_NAME}=${token}`,
        'Path=/',
        'HttpOnly',
        'SameSite=Strict',
        `Max-Age=${SESSION_TTL_SEC}`,
      ];
      if (CFG.secureCookie) cookieParts.push('Secure');
      return sendJson(res, 200, { ok: true, user: CFG.adminUser }, { 'Set-Cookie': cookieParts.join('; ') });
    }

    if (method === 'POST' && pathname === '/api/admin/logout') {
      if (req.headers['x-qdl-admin'] !== '1') {
        return sendJson(res, 403, { ok: false, error: 'Missing CSRF guard header' });
      }
      const cookieParts = [
        `${SESSION_COOKIE_NAME}=`,
        'Path=/',
        'HttpOnly',
        'SameSite=Strict',
        'Max-Age=0',
      ];
      if (CFG.secureCookie) cookieParts.push('Secure');
      return sendJson(res, 200, { ok: true }, { 'Set-Cookie': cookieParts.join('; ') });
    }

    if (method === 'GET' && pathname === '/api/admin/me') {
      const sess = verifySessionCookie(req);
      return sendJson(res, 200, {
        ok: true,
        authenticated: !!sess,
        user: sess?.u || null,
        serverRegion: CFG.serverRegion,
        publicBaseUrl: CFG.publicBaseUrl,
        x25519PubB64: SERVER_X25519_PUB_RAW.toString('base64'),
        ed25519PubB64: SERVER_ED25519_PUB_RAW_B64,
      });
    }

    // ── Admin Stats ──────────────────────────────────────────────────────────
    if (method === 'GET' && pathname === '/api/admin/stats') {
      if (!requireAdmin(req, res)) return;
      const today = new Date().toISOString().slice(0, 10);
      const since7d = Date.now() - 7 * 86400_000;
      const since30d = Date.now() - 30 * 86400_000;

      const totals = db.prepare(`
        SELECT
          COUNT(*) AS totalEvents,
          COUNT(DISTINCT CASE WHEN day = ? THEN client_day_hash END) AS dauToday,
          COUNT(DISTINCT CASE WHEN received_at >= ? THEN client_day_hash END) AS active7d,
          AVG(CASE WHEN avg_dl_bps > 0 AND received_at >= ? THEN avg_dl_bps END) AS avgDlBps7d,
          MAX(CASE WHEN peak_dl_bps > 0 AND received_at >= ? THEN peak_dl_bps END) AS peakDlBps7d,
          AVG(CASE WHEN avg_ul_bps > 0 AND received_at >= ? THEN avg_ul_bps END) AS avgUlBps7d,
          MAX(CASE WHEN peak_ul_bps > 0 AND received_at >= ? THEN peak_ul_bps END) AS peakUlBps7d,
          AVG(CASE WHEN mem_mb > 0 AND received_at >= ? THEN mem_mb END) AS avgMemMb7d,
          SUM(CASE WHEN error_code IS NOT NULL AND received_at >= ? THEN 1 ELSE 0 END) AS errorEvents7d
        FROM telemetry_events
      `).get(today, since7d, since7d, since7d, since7d, since7d, since7d, since7d);

      // Prefer real bytes-weighted speeds from transfer_samples when present (excludes rapid upload & throttled tasks)
      const tsAgg = db.prepare(`
        SELECT
          COUNT(*) AS sampleCount7d,
          SUM(CASE WHEN kind = 'download' THEN 1 ELSE 0 END) AS dlSamples7d,
          SUM(CASE WHEN kind = 'upload' THEN 1 ELSE 0 END) AS ulSamples7d,
          SUM(CASE WHEN kind = 'download' AND outcome = 'done' AND rate_limited = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) AS dlBytes,
          SUM(CASE WHEN kind = 'download' AND outcome = 'done' AND rate_limited = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS dlMs,
          MAX(CASE WHEN kind = 'download' AND outcome = 'done' AND rate_limited = 0 THEN peak_bps ELSE 0 END) AS dlPeak,
          SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND rate_limited = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) AS ulBytes,
          SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND rate_limited = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS ulMs,
          MAX(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND rate_limited = 0 THEN peak_bps ELSE 0 END) AS ulPeak
        FROM transfer_samples
        WHERE received_at >= ?
      `).get(since7d);
      if (tsAgg && tsAgg.dlMs > 0) {
        totals.avgDlBps7d = Math.round((tsAgg.dlBytes * 1000) / tsAgg.dlMs);
        totals.peakDlBps7d = Math.max(totals.peakDlBps7d || 0, tsAgg.dlPeak || 0);
      }
      if (tsAgg && tsAgg.ulMs > 0) {
        totals.avgUlBps7d = Math.round((tsAgg.ulBytes * 1000) / tsAgg.ulMs);
        totals.peakUlBps7d = Math.max(totals.peakUlBps7d || 0, tsAgg.ulPeak || 0);
      }
      totals.sampleCount7d = tsAgg?.sampleCount7d || 0;
      totals.dlSamples7d = tsAgg?.dlSamples7d || 0;
      totals.ulSamples7d = tsAgg?.ulSamples7d || 0;

      const feedbackSummary = db.prepare(`
        SELECT
          COUNT(*) AS total,
          SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS openCount,
          SUM(CASE WHEN status = 'in_progress' THEN 1 ELSE 0 END) AS inProgressCount,
          SUM(CASE WHEN status = 'resolved' THEN 1 ELSE 0 END) AS resolvedCount
        FROM feedback
      `).get();

      const dailySeries = db.prepare(`
        SELECT day, COUNT(DISTINCT client_day_hash) AS activeClients, COUNT(*) AS events,
               SUM(CASE WHEN error_code IS NOT NULL THEN 1 ELSE 0 END) AS errors
        FROM telemetry_events
        WHERE received_at >= ?
        GROUP BY day
        ORDER BY day DESC
        LIMIT 14
      `).all(since30d).reverse();

      const byVersion = db.prepare(`
        SELECT app_version AS label, COUNT(DISTINCT client_day_hash) AS clients, COUNT(*) AS events
        FROM telemetry_events WHERE received_at >= ?
        GROUP BY app_version ORDER BY clients DESC LIMIT 12
      `).all(since30d);

      const byOs = db.prepare(`
        SELECT (os || ' / ' || arch) AS label, COUNT(DISTINCT client_day_hash) AS clients, COUNT(*) AS events
        FROM telemetry_events WHERE received_at >= ?
        GROUP BY os, arch ORDER BY clients DESC LIMIT 12
      `).all(since30d);

      const topErrors = db.prepare(`
        SELECT error_code AS code, MAX(error_summary) AS sample, COUNT(*) AS hits, MAX(received_at) AS lastSeen
        FROM telemetry_events
        WHERE error_code IS NOT NULL AND received_at >= ?
        GROUP BY error_code ORDER BY hits DESC LIMIT 15
      `).all(since30d);

      const recentEvents = db.prepare(`
        SELECT id, received_at, app_version, os, arch, event_type, error_code, error_summary,
               avg_dl_bps, peak_dl_bps, avg_ul_bps, dl_tasks, ul_tasks, retries, mem_mb, uptime_sec
        FROM telemetry_events
        ORDER BY id DESC LIMIT 40
      `).all();

      return sendJson(res, 200, {
        ok: true,
        totals,
        feedbackSummary,
        dailySeries,
        byVersion,
        byOs,
        topErrors,
        recentEvents,
      });
    }

    // ── Admin Transfer Engine Analytics ──────────────────────────────────────
    if (method === 'GET' && pathname === '/api/admin/transfer-stats') {
      if (!requireAdmin(req, res)) return;
      const days = clampInt(url.searchParams.get('days') || 7, 1, 90) || 7;
      const versionFilter = (url.searchParams.get('version') || '').trim().slice(0, 40);
      const osFilter = (url.searchParams.get('os') || '').trim().slice(0, 24);
      const excludeThrottled = url.searchParams.get('excludeThrottled') !== '0';
      const since = Date.now() - days * 86400_000;

      const conds = ['received_at >= ?'];
      const args = [since];
      if (versionFilter) { conds.push('app_version = ?'); args.push(versionFilter); }
      if (osFilter) { conds.push('os = ?'); args.push(osFilter); }
      if (excludeThrottled) { conds.push('rate_limited = 0'); }
      const whereSql = conds.join(' AND ');

      const agg = db.prepare(`
        SELECT
          COUNT(*) AS totalSamples,
          SUM(CASE WHEN kind = 'download' THEN 1 ELSE 0 END) AS dlCount,
          SUM(CASE WHEN kind = 'upload' THEN 1 ELSE 0 END) AS ulCount,
          SUM(CASE WHEN kind = 'download' AND outcome = 'done' THEN 1 ELSE 0 END) AS dlDone,
          SUM(CASE WHEN kind = 'upload' AND outcome = 'done' THEN 1 ELSE 0 END) AS ulDone,
          SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 1 THEN 1 ELSE 0 END) AS rapidCount,
          SUM(CASE WHEN kind = 'download' AND outcome = 'done' AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) AS dlBytes,
          SUM(CASE WHEN kind = 'download' AND outcome = 'done' AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS dlMs,
          MAX(CASE WHEN kind = 'download' AND outcome = 'done' THEN peak_bps ELSE 0 END) AS dlPeakBps,
          SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) AS ulBytes,
          SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS ulMs,
          MAX(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 THEN peak_bps ELSE 0 END) AS ulPeakBps,
          AVG(CASE WHEN hash_ms > 0 THEN hash_ms END) AS avgHashMs,
          SUM(part_retries) AS totalRetries,
          SUM(link_refreshes) AS totalLinkRefreshes,
          SUM(transferred_bytes) AS totalTransferredBytes
        FROM transfer_samples WHERE ${whereSql}
      `).get(...args) || {};

      const percentile = (sorted, p) => {
        if (!sorted.length) return 0;
        const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((sorted.length - 1) * p)));
        return sorted[idx];
      };
      const dlSpeeds = db.prepare(`
        SELECT avg_bps FROM transfer_samples
        WHERE ${whereSql} AND kind = 'download' AND outcome = 'done' AND avg_bps > 0
        ORDER BY avg_bps ASC LIMIT 20000
      `).all(...args).map((r) => Number(r.avg_bps) || 0);
      const ulSpeeds = db.prepare(`
        SELECT avg_bps FROM transfer_samples
        WHERE ${whereSql} AND kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND avg_bps > 0
        ORDER BY avg_bps ASC LIMIT 20000
      `).all(...args).map((r) => Number(r.avg_bps) || 0);

      const summary = {
        totalSamples: agg.totalSamples || 0,
        dlCount: agg.dlCount || 0,
        ulCount: agg.ulCount || 0,
        dlSuccessRate: agg.dlCount ? Math.round(((agg.dlDone || 0) / agg.dlCount) * 1000) / 10 : null,
        ulSuccessRate: agg.ulCount ? Math.round(((agg.ulDone || 0) / agg.ulCount) * 1000) / 10 : null,
        rapidUploadCount: agg.rapidCount || 0,
        rapidUploadRate: agg.ulDone ? Math.round(((agg.rapidCount || 0) / agg.ulDone) * 1000) / 10 : null,
        dlWeightedAvgBps: agg.dlMs > 0 ? Math.round((agg.dlBytes * 1000) / agg.dlMs) : 0,
        dlP50Bps: percentile(dlSpeeds, 0.5),
        dlP90Bps: percentile(dlSpeeds, 0.9),
        dlP95Bps: percentile(dlSpeeds, 0.95),
        dlPeakBps: agg.dlPeakBps || 0,
        ulWeightedAvgBps: agg.ulMs > 0 ? Math.round((agg.ulBytes * 1000) / agg.ulMs) : 0,
        ulP50Bps: percentile(ulSpeeds, 0.5),
        ulP90Bps: percentile(ulSpeeds, 0.9),
        ulP95Bps: percentile(ulSpeeds, 0.95),
        ulPeakBps: agg.ulPeakBps || 0,
        avgHashMs: agg.avgHashMs ? Math.round(agg.avgHashMs) : 0,
        totalRetries: agg.totalRetries || 0,
        totalLinkRefreshes: agg.totalLinkRefreshes || 0,
        totalTransferredBytes: agg.totalTransferredBytes || 0,
      };

      const dailyTrend = db.prepare(`
        SELECT day,
          SUM(CASE WHEN kind = 'download' THEN 1 ELSE 0 END) AS dlCount,
          SUM(CASE WHEN kind = 'upload' THEN 1 ELSE 0 END) AS ulCount,
          SUM(CASE WHEN outcome = 'error' THEN 1 ELSE 0 END) AS errorCount,
          CASE WHEN SUM(CASE WHEN kind = 'download' AND outcome = 'done' AND duration_ms > 0 THEN duration_ms ELSE 0 END) > 0
            THEN CAST(SUM(CASE WHEN kind = 'download' AND outcome = 'done' AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) * 1000.0
              / SUM(CASE WHEN kind = 'download' AND outcome = 'done' AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS INTEGER)
            ELSE 0 END AS avgDlBps,
          CASE WHEN SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) > 0
            THEN CAST(SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) * 1000.0
              / SUM(CASE WHEN kind = 'upload' AND outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS INTEGER)
            ELSE 0 END AS avgUlBps
        FROM transfer_samples
        WHERE ${whereSql}
        GROUP BY day ORDER BY day ASC LIMIT 90
      `).all(...args);

      const byOs = db.prepare(`
        SELECT (os || '/' || arch) AS label, kind, COUNT(*) AS count,
          SUM(CASE WHEN outcome = 'done' THEN 1 ELSE 0 END) AS doneCount,
          CASE WHEN SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) > 0
            THEN CAST(SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) * 1000.0
              / SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS INTEGER)
            ELSE 0 END AS weightedAvgBps,
          MAX(CASE WHEN outcome = 'done' AND rapid_upload = 0 THEN peak_bps ELSE 0 END) AS peakBps,
          ROUND(AVG(part_retries), 2) AS avgRetries
        FROM transfer_samples WHERE ${whereSql}
        GROUP BY os, arch, kind ORDER BY count DESC LIMIT 20
      `).all(...args);

      const byStrategy = db.prepare(`
        SELECT kind, strategy, COUNT(*) AS count,
          SUM(CASE WHEN outcome = 'done' THEN 1 ELSE 0 END) AS doneCount,
          CASE WHEN SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) > 0
            THEN CAST(SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) * 1000.0
              / SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS INTEGER)
            ELSE 0 END AS weightedAvgBps,
          MAX(CASE WHEN outcome = 'done' AND rapid_upload = 0 THEN peak_bps ELSE 0 END) AS peakBps,
          ROUND(AVG(part_retries), 2) AS avgRetries
        FROM transfer_samples WHERE ${whereSql}
        GROUP BY kind, strategy ORDER BY count DESC LIMIT 20
      `).all(...args);

      const bySizeBucket = db.prepare(`
        SELECT kind, size_bucket AS sizeBucket, COUNT(*) AS count,
          SUM(CASE WHEN outcome = 'done' THEN 1 ELSE 0 END) AS doneCount,
          CASE WHEN SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) > 0
            THEN CAST(SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) * 1000.0
              / SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS INTEGER)
            ELSE 0 END AS weightedAvgBps,
          CAST(AVG(hash_ms) AS INTEGER) AS avgHashMs
        FROM transfer_samples WHERE ${whereSql}
        GROUP BY kind, size_bucket
        ORDER BY kind ASC, CASE size_bucket
          WHEN '0' THEN 0 WHEN '<1M' THEN 1 WHEN '1M-10M' THEN 2 WHEN '10M-100M' THEN 3
          WHEN '100M-1G' THEN 4 WHEN '1G-10G' THEN 5 ELSE 6 END ASC
      `).all(...args);

      const byParallel = db.prepare(`
        SELECT kind, parallel, chunk_size AS chunkSize, COUNT(*) AS count,
          SUM(CASE WHEN outcome = 'done' THEN 1 ELSE 0 END) AS doneCount,
          CASE WHEN SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) > 0
            THEN CAST(SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN transferred_bytes ELSE 0 END) * 1000.0
              / SUM(CASE WHEN outcome = 'done' AND rapid_upload = 0 AND duration_ms > 0 THEN duration_ms ELSE 0 END) AS INTEGER)
            ELSE 0 END AS weightedAvgBps,
          ROUND(AVG(part_retries), 2) AS avgRetries
        FROM transfer_samples WHERE ${whereSql} AND rapid_upload = 0
        GROUP BY kind, parallel, chunk_size ORDER BY count DESC LIMIT 20
      `).all(...args);

      const topErrors = db.prepare(`
        SELECT kind, COALESCE(error_code, 'UNKNOWN') AS code, COALESCE(stage, 'unknown') AS stage,
          http_status AS httpStatus, COUNT(*) AS hits, MAX(received_at) AS lastSeen
        FROM transfer_samples
        WHERE ${whereSql} AND outcome = 'error'
        GROUP BY kind, error_code, stage, http_status ORDER BY hits DESC LIMIT 20
      `).all(...args);

      const recentSamples = db.prepare(`
        SELECT id, received_at, app_version, os, arch, kind, outcome, size_bytes, size_bucket,
          transferred_bytes, duration_ms, hash_ms, avg_bps, peak_bps, chunk_size, parallel,
          strategy, part_retries, link_refreshes, rapid_upload, resumed, rate_limited,
          error_code, http_status, stage
        FROM transfer_samples WHERE ${whereSql}
        ORDER BY id DESC LIMIT 50
      `).all(...args);

      const versions = db.prepare('SELECT DISTINCT app_version FROM transfer_samples WHERE received_at >= ? ORDER BY app_version DESC LIMIT 20').all(since).map((r) => r.app_version);
      const oses = db.prepare('SELECT DISTINCT os FROM transfer_samples WHERE received_at >= ? ORDER BY os ASC LIMIT 10').all(since).map((r) => r.os);

      return sendJson(res, 200, {
        ok: true,
        days,
        summary,
        dailyTrend,
        byOs,
        byStrategy,
        bySizeBucket,
        byParallel,
        topErrors,
        recentSamples,
        filterOptions: { versions, oses },
      });
    }

    // ── Admin Feedback Management ────────────────────────────────────────────
    if (method === 'GET' && /^\/api\/admin\/feedback\/\d+\/logs$/.test(pathname)) {
      if (!requireAdmin(req, res)) return;
      const parts = pathname.split('/');
      const id = Number(parts[parts.length - 2]);
      const row = db.prepare('SELECT id, logs_json FROM feedback WHERE id = ?').get(id);
      if (!row) return sendJson(res, 404, { ok: false, error: 'Feedback not found' });
      let logs = [];
      if (row.logs_json) {
        try {
          const parsed = JSON.parse(row.logs_json);
          if (Array.isArray(parsed)) logs = parsed;
        } catch {}
      }
      return sendJson(res, 200, { ok: true, id: row.id, logs });
    }
    if (method === 'GET' && pathname === '/api/admin/feedback') {
      if (!requireAdmin(req, res)) return;
      const statusFilter = url.searchParams.get('status') || '';
      const rows = statusFilter && ['open', 'in_progress', 'resolved', 'archived'].includes(statusFilter)
        ? db.prepare('SELECT * FROM feedback WHERE status = ? ORDER BY updated_at DESC, id DESC LIMIT 100').all(statusFilter)
        : db.prepare('SELECT * FROM feedback ORDER BY updated_at DESC, id DESC LIMIT 100').all();
      return sendJson(res, 200, { ok: true, items: enrichFeedbackRows(rows, { includeAdminFields: true }) });
    }

    if (method === 'PATCH' && /^\/api\/admin\/feedback\/\d+$/.test(pathname)) {
      if (!requireAdmin(req, res, true)) return;
      const id = Number(pathname.split('/').pop());
      const body = await readJsonBody(req, 16 * 1024);
      const allowed = new Set(['open', 'in_progress', 'resolved', 'archived']);
      const status = allowed.has(body.status) ? body.status : undefined;
      const note = body.adminNote !== undefined ? scrubString(body.adminNote, 1000) : undefined;
      const now = Date.now();
      if (status) db.prepare('UPDATE feedback SET status = ?, updated_at = ? WHERE id = ?').run(status, now, id);
      if (note !== undefined) db.prepare('UPDATE feedback SET admin_note = ?, updated_at = ? WHERE id = ?').run(note, now, id);
      return sendJson(res, 200, { ok: true });
    }

    if (method === 'POST' && /^\/api\/admin\/feedback\/\d+\/reply$/.test(pathname)) {
      if (!requireAdmin(req, res, true)) return;
      const parts = pathname.split('/');
      const id = Number(parts[parts.length - 2]);
      const fb = db.prepare('SELECT id, status FROM feedback WHERE id = ?').get(id);
      if (!fb) return sendJson(res, 404, { ok: false, error: 'Feedback not found' });
      const body = await readJsonBody(req, 32 * 1024);
      const message = scrubString(body.message || '', 4000).trim();
      if (!message) return sendJson(res, 400, { ok: false, error: '回复内容不能为空' });
      const allowed = new Set(['open', 'in_progress', 'resolved', 'archived']);
      const nextStatus = allowed.has(body.status) ? body.status : fb.status;
      const now = Date.now();
      let replyId = 0;
      db.exec('BEGIN');
      try {
        const ins = db.prepare(`
          INSERT INTO feedback_messages (feedback_id, sender, message, created_at)
          VALUES (?, 'admin', ?, ?)
        `).run(id, message, now);
        replyId = Number(ins.lastInsertRowid);
        db.prepare('UPDATE feedback SET status = ?, admin_note = ?, updated_at = ? WHERE id = ?')
          .run(nextStatus, message.slice(0, 500), now, id);
        db.exec('COMMIT');
      } catch (e) {
        try { db.exec('ROLLBACK'); } catch {}
        throw e;
      }
      return sendJson(res, 200, {
        ok: true,
        status: nextStatus,
        reply: {
          id: replyId,
          sender: 'admin',
          message,
          createdAt: now,
        },
      });
    }

    if (method === 'DELETE' && /^\/api\/admin\/feedback\/\d+$/.test(pathname)) {
      if (!requireAdmin(req, res, true)) return;
      const id = Number(pathname.split('/').pop());
      db.prepare('DELETE FROM feedback WHERE id = ?').run(id);
      return sendJson(res, 200, { ok: true });
    }

    // ── Admin Release & Direct Package Management ────────────────────────────
    if (method === 'GET' && pathname === '/api/admin/releases') {
      if (!requireAdmin(req, res)) return;
      const rows = db.prepare('SELECT * FROM releases ORDER BY is_latest DESC, id DESC LIMIT 30').all();
      const files = fs.readdirSync(CFG.releasesDir)
        .filter((f) => safeDownloadFilename(f))
        .map((f) => {
          const st = fs.statSync(path.join(CFG.releasesDir, f));
          return { filename: f, size: st.size, mtimeMs: st.mtimeMs, url: `${CFG.publicBaseUrl}/downloads/${encodeURIComponent(f)}` };
        });
      return sendJson(res, 200, { ok: true, releases: rows, files });
    }

    if (method === 'POST' && pathname === '/api/admin/releases') {
      if (!requireAdmin(req, res, true)) return;
      const body = await readJsonBody(req, 64 * 1024);
      const version = String(body.version || '').trim().slice(0, 48);
      if (!version) return sendJson(res, 400, { ok: false, error: 'version is required' });
      const channel = ['stable', 'beta', 'alpha'].includes(body.channel) ? body.channel : 'beta';
      const releaseDate = String(body.releaseDate || new Date().toISOString().slice(0, 10)).slice(0, 32);
      const changelog = String(body.changelog || '').slice(0, 16000);
      const notice = body.notice ? String(body.notice).trim().slice(0, 2000) : null;
      const minVersion = body.minVersion ? String(body.minVersion).trim().slice(0, 48) : null;
      const isLatest = body.isLatest !== false ? 1 : 0;
      const assetsJson = typeof body.assets === 'object' && body.assets !== null
        ? JSON.stringify(body.assets)
        : (typeof body.assetsJson === 'string' ? body.assetsJson : '{}');
      const now = Date.now();

      db.exec('BEGIN');
      try {
        if (isLatest) db.prepare('UPDATE releases SET is_latest = 0').run();
        const existing = db.prepare('SELECT id, assets_json FROM releases WHERE version = ?').get(version);
        if (existing) {
          const finalAssets = (body.assets || body.assetsJson) ? assetsJson : existing.assets_json;
          db.prepare(`
            UPDATE releases
            SET channel = ?, release_date = ?, changelog = ?, notice = ?, min_version = ?, assets_json = ?, is_latest = ?, updated_at = ?
            WHERE id = ?
          `).run(channel, releaseDate, changelog, notice, minVersion, finalAssets, isLatest, now, existing.id);
          db.exec('COMMIT');
          return sendJson(res, 200, { ok: true, id: existing.id, updated: true });
        }
        const info = db.prepare(`
          INSERT INTO releases (version, channel, release_date, changelog, notice, min_version, assets_json, is_latest, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(version, channel, releaseDate, changelog, notice, minVersion, assetsJson, isLatest, now, now);
        db.exec('COMMIT');
        return sendJson(res, 200, { ok: true, id: Number(info.lastInsertRowid), created: true });
      } catch (e) {
        try { db.exec('ROLLBACK'); } catch {}
        throw e;
      }
    }

    if (method === 'POST' && pathname === '/api/admin/releases/upload') {
      if (!requireAdmin(req, res, true)) return;
      const safeName = safeDownloadFilename(url.searchParams.get('filename') || '');
      const assetKey = String(url.searchParams.get('assetKey') || '').trim();
      const version = String(url.searchParams.get('version') || '').trim();
      if (!safeName) return sendJson(res, 400, { ok: false, error: 'Invalid filename (use ASCII letters, numbers, ., _, -)' });
      if (assetKey && !/^[a-z0-9_-]{2,40}$/.test(assetKey)) {
        return sendJson(res, 400, { ok: false, error: 'Invalid assetKey' });
      }
      const destPath = path.join(CFG.releasesDir, safeName);
      const tmpPath = `${destPath}.tmp.${Date.now()}`;
      const hash = crypto.createHash('sha256');
      let size = 0;
      const MAX_UPLOAD = 256 * 1024 * 1024;

      await new Promise((resolve, reject) => {
        const out = fs.createWriteStream(tmpPath);
        let failed = false;
        req.on('data', (chunk) => {
          size += chunk.length;
          if (size > MAX_UPLOAD) {
            failed = true;
            req.destroy();
            out.destroy();
            try { fs.unlinkSync(tmpPath); } catch {}
            reject(Object.assign(new Error('File exceeds 256 MiB limit'), { status: 413 }));
            return;
          }
          hash.update(chunk);
          if (!out.write(chunk)) {
            req.pause();
            out.once('drain', () => req.resume());
          }
        });
        req.on('end', () => {
          if (failed) return;
          out.end(() => resolve());
        });
        req.on('close', () => {
          if (!req.complete && !failed) {
            failed = true;
            out.destroy();
            try { fs.unlinkSync(tmpPath); } catch {}
            reject(Object.assign(new Error('Upload aborted'), { status: 499 }));
          }
        });
        req.on('error', (err) => {
          failed = true;
          out.destroy();
          try { fs.unlinkSync(tmpPath); } catch {}
          reject(err);
        });
        out.on('error', (err) => {
          failed = true;
          try { fs.unlinkSync(tmpPath); } catch {}
          reject(err);
        });
      });

      fs.renameSync(tmpPath, destPath);
      const sha256 = hash.digest('hex');
      const downloadUrl = `${CFG.publicBaseUrl}/downloads/${encodeURIComponent(safeName)}`;

      // Optionally attach directly to specified (or latest) release manifest
      if (assetKey) {
        const rel = version
          ? db.prepare('SELECT * FROM releases WHERE version = ?').get(version)
          : db.prepare('SELECT * FROM releases WHERE is_latest = 1 ORDER BY id DESC LIMIT 1').get();
        if (rel) {
          let assets = {};
          try { assets = JSON.parse(rel.assets_json || '{}') || {}; } catch {}
          assets[assetKey] = { filename: safeName, size, sha256, url: downloadUrl };
          db.prepare('UPDATE releases SET assets_json = ?, updated_at = ? WHERE id = ?')
            .run(JSON.stringify(assets), Date.now(), rel.id);
        }
      }

      return sendJson(res, 200, { ok: true, filename: safeName, size, sha256, url: downloadUrl, assetKey: assetKey || null });
    }

    if (method === 'DELETE' && /^\/api\/admin\/releases\/\d+$/.test(pathname)) {
      if (!requireAdmin(req, res, true)) return;
      const id = Number(pathname.split('/').pop());
      db.prepare('DELETE FROM releases WHERE id = ?').run(id);
      return sendJson(res, 200, { ok: true });
    }

    return sendJson(res, 404, { ok: false, error: 'Not found' });
  } catch (err) {
    const status = err?.status || 500;
    if (status >= 500) console.error('[qdl-hub] Error:', err);
    return sendJson(res, status, { ok: false, error: status >= 500 ? 'Internal server error' : err.message });
  }
}

const server = http.createServer(handleRequest);
server.keepAliveTimeout = 65_000;
server.headersTimeout = 70_000;

server.listen(CFG.port, CFG.host, () => {
  console.log(`[qdl-hub] listening on http://${CFG.host}:${CFG.port} (public: ${CFG.publicBaseUrl}, region: ${CFG.serverRegion})`);
});
