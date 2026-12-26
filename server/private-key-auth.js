'use strict';
// Private-key (mTLS client-certificate) login.
//
// Caddy terminates TLS, verifies the client certificate against Ryan's
// private CA (client_auth { mode verify_if_given }), and forwards the
// verified identity to Tendril in headers it overwrites on every request,
// so a client cannot spoof them through Caddy:
//
//   X-Private-Key-Verified:     "1" only when a certificate was presented
//                               and verified; "0" otherwise
//   X-Private-Key-Subject:      verified subject, e.g. "CN=ai-bot,O=Ryan Philbert"
//   X-Private-Key-Fingerprint:  SHA-256 fingerprint of the certificate DER, hex
//   X-Private-Key-Proxy-Secret: shared secret only Caddy and Tendril know
//
// Tendril trusts those headers only when ALL of these hold (fail closed):
//   1. TENDRIL_PRIVATE_KEY_LOGIN=1 with a valid config,
//   2. the TCP peer is a trusted proxy address (loopback by default; add
//      more with TENDRIL_PRIVATE_KEY_TRUSTED_PROXIES),
//   3. the proxy secret matches TENDRIL_PRIVATE_KEY_PROXY_SECRET
//      (timing-safe, 32+ characters),
//   4. X-Private-Key-Verified is exactly "1",
//   5. the subject is non-empty with a CN and the fingerprint is a real
//      SHA-256 — never the dummy fingerprint of an empty DER
//      (e3b0c442…b855, which Caddy emits when no certificate was presented),
//   6. the certificate matches an allowlist entry (fingerprint and/or CN /
//      subject; when several are given, all must match).
//
// The allowlist lives OUTSIDE the repo (TENDRIL_PRIVATE_KEY_ALLOWLIST_FILE
// or inline TENDRIL_PRIVATE_KEY_ALLOWLIST) and maps a certificate to exactly
// one bot id. Role always comes from the bot record: Ryan's certificate
// mapped to "emroy" is the owner; "ai-bot" mapped to "ai" is a bot, never
// the owner — a known bot CN can never map to emroy, whatever the allowlist
// says. Unmapped certificates get nothing; nothing is granted by CN alone.
// Fingerprint pinning is preferred; CN-only is the fallback (it trusts any
// certificate the CA issues with that CN).
//
// Bot Bearer tokens and the local UI auto-login fallback are untouched.
const fs = require('fs');
const crypto = require('crypto');

const DUMMY_FINGERPRINT = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
// Known bot certificate CNs and the only bot each may ever map to.
const BOT_CN = { 'ai-bot': 'ai', ai: 'ai', wanqing: 'wanqing', xuanyin: 'xuanyin', lacia: 'lacia' };

function normalizeFingerprint(v) {
  const hex = String(v || '').toLowerCase().replace(/[^0-9a-f]/g, '');
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null;
}
function normalizeSubject(v) {
  return String(v || '').trim().replace(/\s*,\s*/g, ',').replace(/\s*=\s*/g, '=').toLowerCase();
}
function parseCN(subject) {
  // Subject may be "CN=ai-bot,O=Ryan Philbert" (or RFC2253-reversed).
  for (const part of String(subject || '').split(/(?<!\\),/)) {
    const m = part.trim().match(/^CN\s*=\s*(.+)$/i);
    if (m) return m[1].trim().replace(/\\,/g, ',');
  }
  return null;
}
function normalizeIp(ip) {
  return String(ip || '').trim().toLowerCase().replace(/^::ffff:/, '');
}
function isLoopback(ip) {
  ip = normalizeIp(ip);
  return ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.');
}
function ipInCidr(ip, cidr) {
  const [net, bitsRaw] = cidr.split('/');
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  const toNum = s => s.split('.').reduce((a, o) => ((a << 8) + Number(o)) >>> 0, 0);
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip) || !/^\d+\.\d+\.\d+\.\d+$/.test(net) || !(bits >= 0 && bits <= 32)) return false;
  if (bits === 0) return true;
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return (toNum(ip) & mask) === (toNum(net) & mask);
}
function isTrustedProxy(ip, trusted) {
  ip = normalizeIp(ip);
  if (isLoopback(ip)) return true;
  return (trusted || []).some(t => {
    t = normalizeIp(t);
    return t.includes('/') ? ipInCidr(ip, t) : ip === t;
  });
}
function secretMatches(given, expected) {
  if (!given || !expected) return false;
  const a = crypto.createHash('sha256').update(String(given)).digest();
  const b = crypto.createHash('sha256').update(String(expected)).digest();
  return crypto.timingSafeEqual(a, b);
}

// Validate one allowlist entry. Returns the normalized entry or throws.
function normalizeEntry(raw, i) {
  if (!raw || typeof raw !== 'object') throw new Error(`entry ${i}: not an object`);
  const bot = String(raw.bot || raw.identity || '').trim().toLowerCase();
  if (!/^[a-z0-9_-]+$/.test(bot)) throw new Error(`entry ${i}: missing/invalid "bot"`);
  const cn = raw.cn ? String(raw.cn).trim() : null;
  const subject = raw.subject ? normalizeSubject(raw.subject) : null;
  let fingerprint = null;
  if (raw.fingerprint) {
    fingerprint = normalizeFingerprint(raw.fingerprint);
    if (!fingerprint) throw new Error(`entry ${i}: fingerprint is not a SHA-256 hex digest`);
    if (fingerprint === DUMMY_FINGERPRINT) throw new Error(`entry ${i}: dummy fingerprint cannot be allowlisted`);
  }
  if (!cn && !subject && !fingerprint) throw new Error(`entry ${i}: needs at least one of fingerprint/cn/subject`);
  // Hard cap: a known bot certificate can only ever be that bot, never owner.
  const cnKey = (cn || parseCN(raw.subject) || '').toLowerCase();
  if (BOT_CN[cnKey] && BOT_CN[cnKey] !== bot) {
    throw new Error(`entry ${i}: bot certificate CN "${cnKey}" may only map to "${BOT_CN[cnKey]}"`);
  }
  return { bot, cn, subject, fingerprint };
}
function parseAllowlist(raw) {
  const parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const list = Array.isArray(parsed) ? parsed : parsed && parsed.entries;
  if (!Array.isArray(list) || !list.length) throw new Error('allowlist is empty');
  return list.map(normalizeEntry);
}

// Load config from env. Any problem disables the feature (fail closed) and
// is reported in `reason` for the server log; never throws.
let fileCache = { path: null, mtimeMs: 0, entries: null, error: null };
function loadConfig(env = process.env) {
  const off = reason => ({ enabled: false, reason, entries: [], secret: null, trusted: [] });
  if (env.TENDRIL_PRIVATE_KEY_LOGIN !== '1') return off('TENDRIL_PRIVATE_KEY_LOGIN is not 1');
  const secret = String(env.TENDRIL_PRIVATE_KEY_PROXY_SECRET || '');
  if (secret.length < 32) return off('TENDRIL_PRIVATE_KEY_PROXY_SECRET missing or shorter than 32 characters');
  let entries;
  try {
    if (env.TENDRIL_PRIVATE_KEY_ALLOWLIST_FILE) {
      const file = env.TENDRIL_PRIVATE_KEY_ALLOWLIST_FILE;
      const stat = fs.statSync(file);
      if (fileCache.path !== file || fileCache.mtimeMs !== stat.mtimeMs) {
        fileCache = { path: file, mtimeMs: stat.mtimeMs, entries: null, error: null };
        try { fileCache.entries = parseAllowlist(fs.readFileSync(file, 'utf8')); }
        catch (e) { fileCache.error = e; }
      }
      if (fileCache.error) throw fileCache.error;
      entries = fileCache.entries;
    } else if (env.TENDRIL_PRIVATE_KEY_ALLOWLIST) {
      entries = parseAllowlist(env.TENDRIL_PRIVATE_KEY_ALLOWLIST);
    } else {
      return off('no allowlist configured (TENDRIL_PRIVATE_KEY_ALLOWLIST_FILE / TENDRIL_PRIVATE_KEY_ALLOWLIST)');
    }
  } catch (e) {
    return off('invalid allowlist: ' + e.message);
  }
  const trusted = String(env.TENDRIL_PRIVATE_KEY_TRUSTED_PROXIES || '')
    .split(',').map(s => s.trim()).filter(Boolean);
  return { enabled: true, reason: null, entries, secret, trusted };
}

function entryMatches(entry, cn, subject, fingerprint) {
  if (entry.fingerprint && entry.fingerprint !== fingerprint) return false;
  if (entry.cn && entry.cn.toLowerCase() !== String(cn || '').toLowerCase()) return false;
  if (entry.subject && entry.subject !== normalizeSubject(subject)) return false;
  return true;
}

// Resolve forwarded headers to a bot id, or null. `headers` is a plain
// object with lowercase names (Express req.headers); `remoteAddress` is the
// TCP peer. Every check above must pass; the caller answers a generic 401.
function resolveIdentity(headers, remoteAddress, config) {
  if (!config || !config.enabled) return null;
  if (!isTrustedProxy(remoteAddress, config.trusted)) return null;
  if (!secretMatches(headers['x-private-key-proxy-secret'], config.secret)) return null;
  if (String(headers['x-private-key-verified'] || '') !== '1') return null;
  const subject = String(headers['x-private-key-subject'] || '').trim();
  const cn = parseCN(subject);
  const fingerprint = normalizeFingerprint(headers['x-private-key-fingerprint']);
  if (!subject || !cn || !fingerprint || fingerprint === DUMMY_FINGERPRINT) return null;
  const entry = config.entries.find(e => entryMatches(e, cn, subject, fingerprint));
  if (!entry) return null;
  // Belt and braces, in case an entry was built without normalizeEntry.
  const cap = BOT_CN[cn.toLowerCase()];
  if (cap && cap !== entry.bot) return null;
  return { bot: entry.bot, cn, subject, fingerprint };
}

// A private-key session stays valid only while the allowlist still maps
// that certificate (same CN + fingerprint) to the same bot, so removing an
// entry revokes live sessions on the next request.
function sessionStillValid(session, config) {
  if (!config || !config.enabled || !session) return false;
  const cap = BOT_CN[String(session.cert_cn || '').toLowerCase()];
  if (cap && cap !== session.bot_id) return false;
  return config.entries.some(e =>
    e.bot === session.bot_id &&
    entryMatches(e, session.cert_cn, session.cert_subject, session.cert_fingerprint));
}

module.exports = {
  DUMMY_FINGERPRINT, BOT_CN, loadConfig, parseAllowlist, resolveIdentity,
  sessionStillValid, parseCN, normalizeFingerprint, isTrustedProxy,
};
