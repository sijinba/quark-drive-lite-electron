#!/usr/bin/env node
'use strict';
/**
 * qdl-hub setup-keys.mjs
 *
 * Generates cryptographic keys & initial admin credentials for /opt/qdl-hub/.env.
 * Run ONCE on the server. Private keys and admin secrets must NEVER be committed to git.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const envPath = process.argv[2] || path.join(process.cwd(), '.env');
if (fs.existsSync(envPath) && !process.argv.includes('--force')) {
  console.error(`[setup-keys] ${envPath} already exists. Refusing to overwrite (use --force to regenerate).`);
  process.exit(1);
}

const x25519 = crypto.generateKeyPairSync('x25519');
const ed25519 = crypto.generateKeyPairSync('ed25519');

const x25519PrivB64 = x25519.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
const x25519PubRawB64 = x25519.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');

const ed25519PrivB64 = ed25519.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
const ed25519PubRawB64 = ed25519.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');

const sessionSecret = crypto.randomBytes(32).toString('hex');
const dailySaltSecret = crypto.randomBytes(32).toString('hex');
const adminPassword = process.env.QDL_ADMIN_PASSWORD || crypto.randomBytes(18).toString('base64url');
const adminSalt = crypto.randomBytes(16).toString('hex');
const adminHash = crypto.scryptSync(adminPassword, adminSalt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');

const lines = [
  '# Quark Drive Lite Hub Server Configuration (DO NOT COMMIT)',
  'HOST=127.0.0.1',
  'PORT=18895',
  'PUBLIC_BASE_URL=https://qdl.xiaodianshiuwu.space',
  'SERVER_REGION=Tokyo (JP)',
  'DATA_DIR=/opt/qdl-hub/data',
  'RELEASES_DIR=/opt/qdl-hub/releases',
  `X25519_PRIVATE_KEY_PKCS8_B64=${x25519PrivB64}`,
  `X25519_PUBLIC_KEY_RAW_B64=${x25519PubRawB64}`,
  `ED25519_PRIVATE_KEY_PKCS8_B64=${ed25519PrivB64}`,
  `ED25519_PUBLIC_KEY_RAW_B64=${ed25519PubRawB64}`,
  `SESSION_SECRET=${sessionSecret}`,
  `DAILY_SALT_SECRET=${dailySaltSecret}`,
  `ADMIN_USER=admin`,
  `ADMIN_PASSWORD_SALT=${adminSalt}`,
  `ADMIN_PASSWORD_HASH=${adminHash}`,
  ''
];

fs.mkdirSync(path.dirname(envPath), { recursive: true });
fs.writeFileSync(envPath, lines.join('\n'), { mode: 0o600 });

console.log(JSON.stringify({
  envPath,
  x25519PublicKeyRawB64: x25519PubRawB64,
  ed25519PublicKeyRawB64: ed25519PubRawB64,
  adminUser: 'admin',
  adminPassword
}, null, 2));
