#!/usr/bin/env node
// service entrypoint - configuration via environment variables

import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { pathToFileURL } from 'node:url';
import { createSurface, pickEndpoint, PROFILE_KEYS } from './site/surface.mjs';

const env = process.env;
const bool = (v, d = false) => (v === undefined ? d : v === '1' || v === 'true');

const PORT = Number(env.PORT || 8080);
const BIND = env.BIND || '0.0.0.0';

// Which surface preset this host serves. It selects the pages, the object
// catalogue and the cache headers, so it is a deployment setting, not decor.
const PROFILE = String(env.PROFILE || 'mirror').toLowerCase();

// Byte and request counters. /api/stats reports these values directly.
const STATS = { bytesIn: 0, bytesOut: 0, requests: 0, sessions: 0 };
const WIRE2 = bool(env.WIRE2, true);          
const QUIET = bool(env.QUIET, false);
const PANEL = bool(env.PANEL, false);             

const HEALTH_PATH = (env.HEALTH_PATH === undefined || env.HEALTH_PATH === '0') ? '' : String(env.HEALTH_PATH);
const HEALTH_BODY = env.HEALTH_BODY || '{"status":"ok"}';

// --- persistent state: endpoint/secret survive restarts when not pinned by env ---
const STATE_FILE = env.STATE_FILE === undefined ? '.gw-state.json' : String(env.STATE_FILE);
const loadState = () => {
  if (!STATE_FILE) return {};
  try {
    const j = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    return j && typeof j === 'object' ? j : {};
  } catch { return {}; }
};
const saveState = (o) => {
  if (!STATE_FILE) return;
  try {
    fs.mkdirSync(path.dirname(path.resolve(STATE_FILE)), { recursive: true });
    fs.writeFileSync(STATE_FILE, JSON.stringify(o, null, 2) + '\n', { mode: 0o600 });
    try { fs.chmodSync(STATE_FILE, 0o600); } catch {  }
  } catch {  }
};
// ENDPOINT is a path, not just a file name. The mirror surface generates
// nested ones (`/dl/debian-12.5.0.iso`), so the check must accept them, and
// what it refuses is only what stops being a plain path: an empty segment,
// `//`, and `.`/`..` traversal.
const EP_OK = (s) => typeof s === 'string' && s.length <= 201 &&
  /^\/(?:[A-Za-z0-9._~-]+\/)*[A-Za-z0-9._~-]+$/.test(s) &&
  !s.split('/').some((seg) => seg === '.' || seg === '..');

const SAVED = loadState();
const ENDPOINT = env.ENDPOINT ||
  (EP_OK(SAVED.endpoint)
    ? SAVED.endpoint
    : pickEndpoint(PROFILE));
const SECRET = env.SECRET ||
  (typeof SAVED.secret === 'string' && /^[!-~]{8,200}$/.test(SAVED.secret)
    ? SAVED.secret
    : crypto.randomBytes(32).toString('hex'));
// NODE_ID pins the wire id. A dashed UUID (8-4-4-4-12) and its 32 hex
// characters name the same 16 bytes, so both are accepted and the dashes are
// dropped. Without NODE_ID the id is derived as an RFC 4122 version-5 UUID
// over a fixed namespace, so a client that builds the id the same way lands
// on the same 16 bytes instead of a raw hash it can never reproduce.
const NS_BYTES = Buffer.from('3b6f2c84-5c1e-4f7a-9d02-8e51a4c6b7d0'.replace(/-/g, ''), 'hex');
const uuidV5 = (name) => {
  const h = crypto.createHash('sha1').update(Buffer.concat([NS_BYTES, Buffer.from(name, 'utf8')])).digest();
  const b = Buffer.from(h.subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x50;   // version 5
  b[8] = (b[8] & 0x3f) | 0x80;   // RFC 4122 variant
  return b;
};
const NODE_ID_HEX = env.NODE_ID === undefined ? '' : String(env.NODE_ID).replace(/-/g, '');
const ID_FROM_ENV = /^[0-9a-fA-F]{32}$/.test(NODE_ID_HEX);
const ID = ID_FROM_ENV ? Buffer.from(NODE_ID_HEX, 'hex') : uuidV5(SECRET);

const uuidStr = (b) => {
  const h = Buffer.from(b).toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};
// `--links` prints what a client needs to dial in. It never prints SECRET or
// the dialect passwords; those stay in the environment.
const LINK_DUMP = process.argv.includes('--links');

const die = (msg) => { console.error('[cfg] ' + msg); process.exit(1); };
if (env.ENDPOINT !== undefined && !EP_OK(env.ENDPOINT)) {
  die('ENDPOINT must start with / and be a plain path of A-Za-z0-9._~- segments (no empty, . or .. segments).');
}
if (env.SECRET !== undefined && !/^[!-~]{8,200}$/.test(env.SECRET)) {
  die('SECRET must be 8-200 printable ASCII characters without spaces.');
}
if (env.NODE_ID !== undefined && !ID_FROM_ENV) {
  die('NODE_ID must be a UUID (8-4-4-4-12) or 32 hex characters.');
}

// The binary dialects are opt-in. B in particular must never default on: it
// authenticates with a hash of KEY_B, and falling back to SECRET would make
// the main key double as a dialect password that is brute-forceable offline.
const BIN_A_ON = bool(env.BIN_A, false);
const BIN_B_ON = bool(env.BIN_B, false);
const BIN_ON = BIN_A_ON || BIN_B_ON;
const hexKey = (s) => {
  const hex = String(s).replace(/-/g, '');
  return /^[0-9a-fA-F]{32}$/.test(hex) ? Buffer.from(hex, 'hex') : null;
};
const KEY_A_BUF = env.KEY_A_BUF === undefined ? ID : hexKey(env.KEY_A_BUF);
const KEY_B_PW = env.KEY_B === undefined ? '' : String(env.KEY_B);

const KEY_B_HASH = crypto.createHash('sha224').update(KEY_B_PW, 'utf8').digest();

if (env.KEY_A_BUF !== undefined && !KEY_A_BUF) {
  die('KEY_A_BUF must be a UUID (8-4-4-4-12) or 32 hex characters.');
}
if (BIN_B_ON && !KEY_B_PW) die('KEY_B is required when BIN_B is on.');
if (BIN_B_ON && !/^[!-~]{1,200}$/.test(KEY_B_PW)) {
  die('KEY_B must be 1-200 printable ASCII characters without spaces.');
}

const SUBS = (env.SUBPROTO || 'graphql-transport-ws,graphql-ws,mqtt,echo')
  .split(',').map((s) => s.trim()).filter(Boolean);

const ACK_V2 = env.ACK_FRAME !== undefined ? Buffer.from(env.ACK_FRAME) : Buffer.from('{"type":"connection_ack"}');

const ACK_PAD = (q) => Buffer.from(`{"type":"connection_ack","payload":{"pad":${q}}}`);

const SUB_ERR = (id) => Buffer.from(JSON.stringify({ id, type: 'error', payload: [{ message: 'PersistedQueryNotFound' }] }));
const SUB_DONE = (id) => Buffer.from(JSON.stringify({ id, type: 'complete' }));
const ACK_COMPAT = Buffer.from([0, 0]);

const MSG_ERR = (m) => Buffer.from(JSON.stringify({ type: 'connection_error', payload: [{ message: m }] }));
const ERR_V2 = env.ERR_FRAME !== undefined ? Buffer.from(env.ERR_FRAME) : MSG_ERR('Unauthorized');
const ERR_INIT_TIMEOUT = MSG_ERR('Connection initialisation timeout');
const ERR_TOO_MANY_INIT = MSG_ERR('Too many initialisation requests');
const ERR_BAD_MSG = MSG_ERR('Invalid message received');
const ERR_UNAVAIL = MSG_ERR('Service unavailable');

const PING_TEXT = Buffer.from('{"type":"ping"}');
const PONG_TEXT = Buffer.from('{"type":"pong"}');

const subNext = (id) => Buffer.from(JSON.stringify({ type: 'next', id, payload: { data: null, errors: [{ message: 'Unknown field.' }] } }));
const subDone = (id) => Buffer.from(JSON.stringify({ type: 'complete', id }));

const PADQ_CFG = Math.min(65536, Math.max(128, Number(env.PADQ || 512) || 512));
const COALESCE_MS = Math.min(50, Math.max(0, Number(env.COALESCE_MS ?? 3)));
const randChunk = (q) => Math.min(65535, q * 4 + Math.floor(Math.random() * (q * 12 + 1)));

export const encUnit = (data, q) => {
  if (data.length > 0xffff) throw new RangeError('padding unit payload exceeds 65535 bytes');
  const need = 2 + data.length;
  const total = Math.ceil(need / q) * q;
  const out = Buffer.alloc(total);
  out.writeUInt16BE(data.length, 0);
  data.copy(out, 2);
  if (total > need) crypto.randomBytes(total - need).copy(out, need);   
  return out;
};

export const decUnit = (buf) => {
  if (buf.length < 2) return null;
  const n = buf.readUInt16BE(0);
  if (n > buf.length - 2) return null;
  return buf.subarray(2, 2 + n);
};

const ALLOW_LOOPBACK = bool(env.ALLOW_LOOPBACK, false);
const ALLOW_PRIVATE = bool(env.ALLOW_PRIVATE, false);
const DENY_PORTS = new Set((env.DENY_PORTS ||
  '22,23,25,110,143,445,512,513,514,1433,1521,3306,3389,5432,5900,6379,9200,9300,11211,2375,2376,27017'
).split(',').map((s) => Number(s.trim())).filter((n) => Number.isInteger(n)));

const MAX_FRAME = Number(env.MAX_FRAME || 1 << 20);          
const MAX_BUFFER = Number(env.MAX_BUFFER || 4 << 20);        
const MAX_SESSIONS = Number(env.MAX_SESSIONS || 256);
const HS_TIMEOUT = Number(env.HS_TIMEOUT_MS || 10_000);      

// --- idle behaviour --------------------------------------------------------
// Two rules drive this, in order:
//   1. throughput is never capped. When bytes are moving they move at link
//      speed: no sleeps, no token bucket, no artificial pacing.
//   2. the keep-alive interval grows while the connection carries no data and
//      returns to its nominal cadence as soon as data moves again.
//
// ACTIVE  <= IDLE_ACTIVE_MS since last byte  -> nominal interval
// QUIET   <= IDLE_DEEP_MS                    -> x PING_QUIET_MULT
// DEEP    beyond that                        -> x PING_DEEP_MULT, minimal frames
const IDLE_ACTIVE_MS = Math.max(1000, Number(env.IDLE_ACTIVE_MS || 45_000));
const IDLE_DEEP_MS = Math.max(IDLE_ACTIVE_MS, Number(env.IDLE_DEEP_MS || 300_000));
const PING_QUIET_MULT = Math.min(20, Math.max(1, Number(env.PING_QUIET_MULT || 3)));
const PING_DEEP_MULT = Math.min(60, Math.max(PING_QUIET_MULT, Number(env.PING_DEEP_MULT || 9)));

// 0 = never reap. An idle connection may stay open indefinitely.
const IDLE_TIMEOUT = Number(env.IDLE_TIMEOUT_MS !== undefined ? env.IDLE_TIMEOUT_MS : 0);
const IDLE_TICK = Math.max(1000, Math.min(15_000, Math.floor(Math.max(IDLE_TIMEOUT, 4000) / 4)));
const PING_MS = Number(env.PING_MS || 30_000);
const PING_JITTER = Math.min(0.9, Math.max(0, Number(env.PING_JITTER ?? 0.3) || 0));

// TLS is opt-in. Set it when the port is exposed directly; leave it off when
// a load balancer or platform edge already terminates TLS, because a second
// layer inside the container is redundant and costs an extra handshake.
const TLS_CERT = env.TLS_CERT ? String(env.TLS_CERT) : '';
const TLS_KEY = env.TLS_KEY ? String(env.TLS_KEY) : '';
const TLS_ON = !!(TLS_CERT && TLS_KEY);

const NOT_FOUND = '<!doctype html><html><head><meta charset="utf-8"><title>404 Not Found</title></head>' +
  '<body><h1>404 Not Found</h1></body></html>';

let dateMemo = { at: 0, s: '' };
const httpDate = () => {
  const t = Math.floor(Date.now() / 1000);
  if (dateMemo.at !== t) dateMemo = { at: t, s: new Date(t * 1000).toUTCString() };
  return dateMemo.s;
};
const raw404 = () => Buffer.from(
  'HTTP/1.1 404 Not Found\r\n' +
  `Date: ${httpDate()}\r\n` +
  'Content-Type: text/html; charset=utf-8\r\n' +
  `Content-Length: ${Buffer.byteLength(NOT_FOUND)}\r\n` +
  'Connection: close\r\n\r\n' + NOT_FOUND);

const rawHealth = () => Buffer.from(
  'HTTP/1.1 200 OK\r\n' +
  `Date: ${httpDate()}\r\n` +
  'Content-Type: application/json; charset=utf-8\r\n' +
  `Content-Length: ${Buffer.byteLength(HEALTH_BODY)}\r\n` +
  'Connection: close\r\n\r\n' + HEALTH_BODY);

const PANEL_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
  '<title>status</title></head><body><h1>Service status</h1>' +
  '<p>Operational</p></body></html>';

const SERVER_BANNER = env.SERVER_BANNER === undefined ? 'nginx/1.24.0' : String(env.SERVER_BANNER);

// The public surface: the pages, the object catalogue and the headers the
// selected preset serves.
const SITE = createSurface({
  profile: PROFILE,
  // SITE_DIR is resolved against the process cwd. An empty value, or a value
  // that is not a directory, means "serve nothing from disk" rather than
  // letting every path fall through to the 404 body.
  siteDir: (() => {
    const d = env.SITE_DIR === undefined ? '' : String(env.SITE_DIR);
    if (!d) return '';
    const abs = path.resolve(d);
    try { return fs.statSync(abs).isDirectory() ? abs : ''; } catch { return ''; }
  })(),
  // Bundled stylesheet/script assets for the generated pages.
  assetDir: (() => {
    const d = env.ASSET_DIR === undefined ? path.join(process.cwd(), 'public', 'assets') : String(env.ASSET_DIR);
    if (!d) return '';
    const abs = path.resolve(d);
    try { return fs.statSync(abs).isDirectory() ? abs : ''; } catch { return ''; }
  })(),
  banner: SERVER_BANNER,
  stats: () => ({ ...STATS, sessions: sessions.size }),
});

const STATUS_TEXT = {
  200: 'OK', 204: 'No Content', 206: 'Partial Content', 301: 'Moved Permanently',
  304: 'Not Modified', 403: 'Forbidden', 404: 'Not Found', 416: 'Range Not Satisfiable',
};

function rawHead(r, method = 'GET') {
  const st = STATUS_TEXT[r.status] || 'OK';
  const body = Buffer.isBuffer(r.body) ? r.body : Buffer.from(r.body || '');
  const h = r.headers || {};
  const lines = [`HTTP/1.1 ${r.status} ${st}`];
  if (!('Date' in h)) lines.push(`Date: ${httpDate()}`);
  for (const k of Object.keys(h)) {
    const v = h[k];
    if (v === undefined || v === null || v === '') continue;
    lines.push(`${k}: ${v}`);
  }
  if (r.status !== 304 && !('Content-Length' in h)) lines.push(`Content-Length: ${body.length}`);
  lines.push('Connection: close');
  return Buffer.from(lines.join('\r\n') + '\r\n\r\n');
}

function rawReply(r, method = 'GET') {
  const head = rawHead(r, method);
  if (method === 'HEAD' || r.status === 304) return head;
  const body = Buffer.isBuffer(r.body) ? r.body : Buffer.from(r.body || '');
  return body.length ? Buffer.concat([head, body]) : head;
}

// Resolves true once the socket can take more, false if it went away first.
const drained = (sock) => new Promise((resolve) => {
  const done = (ok) => {
    sock.off('drain', onDrain);
    sock.off('close', onGone);
    sock.off('error', onGone);
    resolve(ok);
  };
  const onDrain = () => done(true);
  const onGone = () => done(false);
  sock.once('drain', onDrain);
  sock.once('close', onGone);
  sock.once('error', onGone);
});

// Stream a large object out in bounded slices. The head goes first with its
// full Content-Length, then every slice is written under backpressure, and the
// socket is closed only after the last byte — so the body is exactly as long
// as the header says, at any file size.
async function streamReply(sock, r, method) {
  if (!sock || sock.destroyed || !sock.writable) return;
  const stream = r.stream;
  let outstanding = false;
  try {
    const head = rawHead(r, method);
    STATS.bytesOut += head.length;
    outstanding = sock.write(head) === false;
    if (outstanding && !(await drained(sock))) return;

    const block = Math.min(Math.max(4096, Number(stream.block) || 65536), 1 << 20);
    const total = stream.size;
    for (let pos = 0; pos < total;) {
      if (sock.destroyed || !sock.writable) return;
      const n = Math.min(block, total - pos);
      const chunk = stream.read(pos, pos + n);
      if (!chunk || chunk.length !== n) throw new Error('short read at ' + pos);
      pos += n;
      STATS.bytesOut += chunk.length;
      outstanding = sock.write(chunk) === false;
      if (outstanding && !(await drained(sock))) return;
    }
    sock.end();
  } catch {
    try { sock.destroy(); } catch {  }
  }
}

const reqPath = (alt) => { try { return new URL(alt, 'http://x').pathname; } catch { return null; } };

const log = (...a) => { if (!QUIET) console.log(...a); };

const inCidr4 = (ip, base, bits) => {
  const toN = (s) => s.split('.').reduce((x, o) => ((x << 8) >>> 0) + Number(o), 0) >>> 0;
  const m = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return ((toN(ip) & m) >>> 0) === ((toN(base) & m) >>> 0);
};

const V4_HARD_BLOCK = [['0.0.0.0', 8], ['169.254.0.0', 16], ['198.18.0.0', 15],
  ['224.0.0.0', 4], ['240.0.0.0', 4], ['192.0.0.0', 24]];
const V4_SOFT_BLOCK = [['127.0.0.0', 8], ['10.0.0.0', 8], ['172.16.0.0', 12],
  ['192.168.0.0', 16], ['100.64.0.0', 10]];

function v6bytes(ip) {
  let s = ip, tail = null;
  if (s.includes('.')) {                                  
    const i = s.lastIndexOf(':');
    const v4 = s.slice(i + 1);
    tail = Buffer.from(v4.split('.').map(Number));
    s = s.slice(0, i + 1) + '0:0';
  }
  const [h, t] = s.includes('::') ? s.split('::') : [s, ''];
  const head = h ? h.split(':').filter(Boolean) : [];
  const last = t ? t.split(':').filter(Boolean) : [];
  const fill = 8 - (head.length + last.length);
  const groups = [...head, ...Array(Math.max(0, fill)).fill('0'), ...last].slice(0, 8);
  const b = Buffer.alloc(16);
  groups.forEach((g, i) => b.writeUInt16BE(parseInt(g || '0', 16) & 0xffff, i * 2));
  if (tail) tail.copy(b, 12);
  return b;
}

export function blockedReason(addr, port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) return 'bad-port';
  if (DENY_PORTS.has(port)) return 'denied-port';
  const fam = net.isIP(addr);
  if (fam === 4) {
    if (V4_HARD_BLOCK.some(([b, m]) => inCidr4(addr, b, m))) return 'blocked-range';
    if (V4_SOFT_BLOCK.some(([b, m]) => inCidr4(addr, b, m))) {
      const loop = inCidr4(addr, '127.0.0.0', 8);
      if (loop && ALLOW_LOOPBACK) return null;
      if (!loop && ALLOW_PRIVATE) return null;
      return loop ? 'loopback' : 'private';
    }
    return null;
  }
  if (fam === 6) {
    const b = v6bytes(addr);
    const allZero = b.every((x) => x === 0);
    const isV4mapped = b.subarray(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;
    if (isV4mapped) return blockedReason([...b.subarray(12)].join('.'), port);
    if (allZero) return 'unspecified';
    if (b.subarray(0, 15).every((x) => x === 0) && b[15] === 1) return ALLOW_LOOPBACK ? null : 'loopback';
    if ((b[0] & 0xfe) === 0xfc) return ALLOW_PRIVATE ? null : 'unique-local';
    if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return 'link-local';
    if (b[0] === 0xff) return 'multicast';
    return null;
  }
  return 'bad-addr';
}

export function firstBlocked(addrs, port) {
  for (const a of addrs) {
    const why = blockedReason(a, port);
    if (why) return { address: a, why };
  }
  return null;
}

export function resolveTarget(host, port, cb) {
  const fam = net.isIP(host);
  if (fam) {
    const why = blockedReason(host, port);
    return cb(why ? new Error(why) : null, host, fam);
  }
  if (!/^[A-Za-z0-9._-]{1,253}$/.test(host)) return cb(new Error('bad-host'));
  dns.lookup(host, { all: true, verbatim: true }, (err, list) => {
    if (err || !list || !list.length) return cb(err || new Error('dns'));
    const bad = firstBlocked(list.map((a) => a.address), port);
    if (bad) return cb(new Error('blocked-by-policy:' + bad.address));  
    cb(null, list[0].address, list[0].family);   
  });
}

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const acceptKey = (k) => crypto.createHash('sha1').update(k + WS_GUID).digest('base64');

const EMPTY = Buffer.alloc(0);        

function frameOp(op, payload) {
  const len = payload.length;
  let h;
  if (len < 126) { h = Buffer.alloc(2); h[1] = len; }
  else if (len < 65536) { h = Buffer.alloc(4); h[1] = 126; h.writeUInt16BE(len, 2); }
  else { h = Buffer.alloc(10); h[1] = 127; h.writeBigUInt64BE(BigInt(len), 2); }
  h[0] = 0x80 | op;
  return Buffer.concat([h, payload]);
}

const frame = (d) => frameOp(0x2, d);

function closeFrame(code, reason) {
  const r = reason ? Buffer.from(reason) : Buffer.alloc(0);
  const p = Buffer.alloc(2 + r.length);
  p.writeUInt16BE(code, 0);
  r.copy(p, 2);
  return frameOp(0x8, p.subarray(0, 125));
}

export function readFrame(b, max = MAX_FRAME) {
  if (b.length < 2) return null;
  const op = b[0] & 0x0f, fin = !!(b[0] & 0x80), masked = !!(b[1] & 0x80);
  let len = b[1] & 0x7f, off = 2;
  if (len === 126) { if (b.length < 4) return null; len = b.readUInt16BE(2); off = 4; }
  else if (len === 127) {
    if (b.length < 10) return null;
    const big = b.readBigUInt64BE(2);
    if (big > BigInt(max)) return { err: 'too-large' };      
    len = Number(big); off = 10;
  }
  if (len > max) return { err: 'too-large' };                
  if (!masked && op !== 0x8) return { err: 'unmasked' };     
  const moff = off + (masked ? 4 : 0);
  if (op >= 0x8 && len > 125) return { err: 'bad-control' }; 
  if (b.length < moff + len) return null;
  const payload = Buffer.from(b.subarray(moff, moff + len));
  if (masked) {
    const m = b.subarray(off, moff);
    for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3];
  }
  return { op, fin, payload, rest: b.subarray(moff + len) };
}

export function parseHead(buf, id = ID) {
  if (buf.length < 19) return null;
  if (!crypto.timingSafeEqual(buf.subarray(1, 17), id)) return { bad: true };  
  const ext = buf[17];
  if (buf.length < 22 + ext) return null;
  const cmd = buf[18 + ext];
  const port = buf.readUInt16BE(19 + ext);
  const kind = buf[21 + ext];
  let addr, off;
  if (kind === 1) {
    if (buf.length < 26 + ext) return null;
    addr = [...buf.subarray(22 + ext, 26 + ext)].join('.');
    off = 26 + ext;
  } else if (kind === 2) {
    if (buf.length < 23 + ext) return null;
    const l = buf[22 + ext];
    if (!l) return { bad: true };
    if (buf.length < 23 + ext + l) return null;
    addr = buf.subarray(23 + ext, 23 + ext + l).toString('latin1');
    off = 23 + ext + l;
  } else if (kind === 3) {
    if (buf.length < 38 + ext) return null;
    addr = buf.subarray(22 + ext, 38 + ext).toString('hex').match(/.{4}/g).join(':');
    off = 38 + ext;
  } else return { bad: true };
  if (cmd !== 1) return { bad: true };
  return { addr, port, rest: buf.subarray(off) };
}

export function buildHead(addr, port, { ext = Buffer.alloc(0) } = {}) {
  const fam = net.isIP(addr);
  let kind, mid;
  if (fam === 4) { kind = 1; mid = Buffer.from(addr.split('.').map(Number)); }
  else if (fam === 6) {
    kind = 3;
    const b = v6bytes(addr);
    mid = Buffer.from(b.toString('hex'), 'hex');
  } else {
    kind = 2;
    const b = Buffer.from(addr, 'latin1');
    mid = Buffer.concat([Buffer.from([b.length]), b]);
  }
  const p = Buffer.alloc(2);
  p.writeUInt16BE(port, 0);
  return Buffer.concat([Buffer.from([1]), ID, Buffer.from([ext.length]), ext,
    Buffer.from([1]), p, Buffer.from([kind]), mid]);
}

export function parseAltBReq(b) {
  if (b.length < 3) return null;
  const cmd = b[0], atyp = b[1];
  let addr, off;
  if (atyp === 1) {
    if (b.length < 8) return null;
    addr = [...b.subarray(2, 6)].join('.'); off = 6;
  } else if (atyp === 3) {
    const l = b[2];
    if (b.length < 5 + l) return null;
    addr = b.subarray(3, 3 + l).toString('latin1'); off = 3 + l;
  } else if (atyp === 4) {
    if (b.length < 20) return null;
    addr = b.subarray(2, 18).toString('hex').match(/.{4}/g).join(':'); off = 18;
  } else return { bad: true };
  const port = b.readUInt16BE(off);
  if (cmd !== 1) return { bad: true };
  if (!addr || !port) return { bad: true };
  const tail = b.subarray(off + 2);
  const rest = tail.length >= 2 && tail[0] === 0x0d && tail[1] === 0x0a ? tail.subarray(2) : tail;
  return { addr, port, rest };
}

const sessions = new Set();

function deny(socket, pathname = null) {       
  try { socket.end(denyBytes(pathname)); } catch {  }   
  setTimeout(() => { try { socket.destroy(); } catch {  } }, 1000).unref?.();
}

const denyBytes = (pathname) => {
  if (pathname !== null) {
    const r = SITE.handle(pathname, 'GET', {});
    // Only a complete, small reply can stand in for the refusal. A streamed
    // object would need its whole body to be honest about Content-Length, so
    // a refused request never gets one: it gets the plain 404 instead.
    if (r && !r.stream && r.body && r.body.length <= 65536) return rawReply(r);
  }
  return raw404();
};

function session(socket, { early, head, v2, alt = false }) {
  let dead = false;
  let rx = head && head.length ? head : Buffer.alloc(0);   
  let hs = early && early.length ? early : Buffer.alloc(0);
  let frag = Buffer.alloc(0);
  let up = null;
  let dialing = false;
  let pre = Buffer.alloc(0);
  let inited = !v2;                          
  let initCount = 0;

  let altMode = null;
  let altBuf = Buffer.alloc(0);
  
  let padQ = 0;
  let outBuf = Buffer.alloc(0);
  let outTimer = null;

  sessions.add(socket);
  if (alt) {

    
    socket.setKeepAlive(true, 60_000);
  } else if (IDLE_TIMEOUT > 0) socket.setTimeout(IDLE_TIMEOUT);    
  socket.setNoDelay(true);                                  

  
  
  let lastIn = Date.now();
  let lastOut = Date.now();
  // Silence is measured on payload, not on control frames. Counting our own
  // heartbeat would make the link look busy forever and the idle stages would
  // never engage.
  let lastData = Date.now();
  const idleReap = (!alt && IDLE_TIMEOUT > 0) ? setInterval(() => {
    if (dead) return;
    if (Date.now() - lastIn > IDLE_TIMEOUT) finish(1000, null);
  }, IDLE_TICK) : null;
  idleReap?.unref?.();

  const finish = (code, reason) => {
    if (dead) return;
    dead = true;
    sessions.delete(socket);
    try { socket.end(closeFrame(code, reason)); } catch {  }
    setTimeout(() => { try { socket.destroy(); } catch {  } }, 800).unref?.();
    if (up) { try { up.destroy(); } catch {  } }
    clearTimeout(pingTimer);
    clearInterval(idleReap);
    clearTimeout(hsTimer);
    clearTimeout(outTimer);
  };

  // Nothing in here paces or caps throughput. The only thing it does under
  // load is stop reading the upstream while the kernel send buffer is full,
  // so a fast transfer costs memory in the socket buffer, not in the heap.
  let bpPaused = false;
  const send = (buf) => {
    if (dead) return;
    try {
      STATS.bytesOut += buf.length;
      lastOut = Date.now();
      if (socket.write(buf) === false && up && !bpPaused) {
        bpPaused = true;
        up.pause();
        socket.once('drain', () => {
          bpPaused = false;
          try { if (!dead && up) up.resume(); } catch {  }
        });
      }
    } catch { finish(1006); }
  };

  // The same rule in the other direction: socket -> target. When the target
  // stops reading, stop reading the client until it drains. Without this a
  // fast client fills the heap behind a slow target, and MAX_BUFFER ends up
  // killing a session that was only waiting.
  let upBpPaused = false;
  const upWrite = (d) => {
    if (dead || !up || !d || !d.length) return false;
    let ok = true;
    try { ok = up.write(d); } catch { return false; }
    if (ok === false && !upBpPaused) {
      upBpPaused = true;
      try { socket.pause(); } catch {  }
      up.once('drain', () => {
        upBpPaused = false;
        if (!dead) { try { socket.resume(); } catch {  } }
      });
    }
    return ok;
  };

  

  
  const outFlush = () => {
    outTimer = null;
    if (dead || !outBuf.length) return;
    const data = outBuf;
    outBuf = Buffer.alloc(0);
    if (padQ <= 0) { send(frame(data)); return; }
    for (let off = 0; off < data.length;) {
      const n = Math.min(data.length - off, randChunk(padQ));
      send(frame(encUnit(data.subarray(off, off + n), padQ)));
      off += n;
    }
  };
  const outWrite = (d) => {
    if (dead || !d || !d.length) return;
    lastData = Date.now();
    wake();
    if (padQ <= 0) { send(frame(d)); return; }          
    outBuf = outBuf.length ? Buffer.concat([outBuf, d]) : d;
    if (outBuf.length >= padQ * 16) { outFlush(); return; }   
    if (!outTimer) { outTimer = setTimeout(outFlush, COALESCE_MS); outTimer.unref?.(); }
  };

  
  const upErr = v2
    ? () => { send(frameOp(0x1, ERR_UNAVAIL)); finish(1011, null); }
    : () => finish(1002, null);
  
  const hsTimer = setTimeout(() => {
    if (v2) { send(frameOp(0x1, ERR_INIT_TIMEOUT)); return finish(4408, null); }
    finish(1002, null);
  }, HS_TIMEOUT);

  

  // Keep-alive, three stages.
  //
  // This never touches throughput: while bytes are moving the connection runs
  // at link speed and the pulse keeps its nominal cadence. The interval only
  // stretches while the connection carries nothing.
  let pingTimer = null;
  let pingMode = 0;                                  // 0 active, 1 quiet, 2 deep

  const idleMode = () => {
    const gap = Date.now() - lastData;
    if (gap < IDLE_ACTIVE_MS) return 0;
    if (gap < IDLE_DEEP_MS) return 1;
    return 2;
  };
  const pingMult = (m) => (m === 2 ? PING_DEEP_MULT : m === 1 ? PING_QUIET_MULT : 1);

  const schedulePing = (m) => {
    const j = 1 + (Math.random() * 2 - 1) * PING_JITTER;
    const base = PING_MS * pingMult(m);
    pingTimer = setTimeout(() => {
      pingTimer = null;
      if (dead) return;
      const nm = idleMode();
      pingMode = nm;
      if (v2 ? inited : !!up) send(v2 ? frameOp(0x1, PING_TEXT) : frameOp(0x9, EMPTY));
      schedulePing(nm);
    }, Math.max(1000, Math.round(base * j)));
    pingTimer.unref?.();
  };

  // Traffic resumed: snap straight back to the active cadence instead of
  // waiting out whatever long timer the idle stage installed.
  const wake = () => {
    if (PING_MS <= 0 || alt || pingMode === 0) return;
    pingMode = 0;
    if (pingTimer) { clearTimeout(pingTimer); pingTimer = null; }
    schedulePing(0);
  };

  if (PING_MS > 0 && !alt) { pingMode = idleMode(); schedulePing(pingMode); }

  

  const dial = (addr, port, { ack = true, lead = EMPTY, ackBytes = null } = {}) => {
    dialing = true;
    resolveTarget(addr, port, (err, host, family) => {       
      if (dead) return;
      if (err) {
        dialing = false;
        if (v2) send(frameOp(0x1, ERR_V2));
        return finish(v2 ? 4401 : 1008, null);
      }
      up = net.connect({ host, port, family });
      const ct = setTimeout(() => { if (dialing) { try { up.destroy(); } catch {  } upErr(); } }, HS_TIMEOUT);  
      ct.unref?.();
      up.on('connect', () => {
        clearTimeout(ct);
        dialing = false;
        if (ack) send(ackBytes ? frame(ackBytes) : (v2 ? frame(ACK_V2) : frame(ACK_COMPAT)));   
        if (lead && lead.length) upWrite(lead);
        if (pre.length) { const b = pre; pre = Buffer.alloc(0); upWrite(b); }
      });
      up.on('data', outWrite);   
      up.on('error', upErr);
      up.on('close', () => finish(1000, null));
    });
  };

  
  // A wrong suite, a wrong password or a malformed handshake gets no reply:
  // the connection is torn down without a close frame. `finish()` writes one,
  // and a close frame here would be a protocol-level answer that a plain
  // HTTP/1.1 stack would not send.
  const altErr = () => {
    if (dead) return;
    dead = true;
    sessions.delete(socket);
    clearTimeout(pingTimer);
    clearInterval(idleReap);
    clearTimeout(hsTimer);
    clearTimeout(outTimer);
    if (up) { try { up.destroy(); } catch {  } }
    try { socket.destroy(); } catch {  }
  };

  const altAStep = () => {
    const h = parseHead(altBuf, KEY_A_BUF);              
    if (!h) return;                                 
    if (h.bad) return altErr();                     
    altBuf = Buffer.alloc(0);
    clearTimeout(hsTimer);
    dial(h.addr, h.port, { ackBytes: Buffer.from([0x00, 0x00]), lead: h.rest });   
  };

  const altBStep = () => {
    if (altBuf.length < 58) return;
    if (altBuf[56] !== 0x0d || altBuf[57] !== 0x0a) return altErr();
    const given = Buffer.from(altBuf.subarray(0, 56).toString('latin1').toLowerCase(), 'hex');
    if (given.length !== 28) return altErr();
    if (KEY_B_HASH.length !== 28 || !crypto.timingSafeEqual(given, KEY_B_HASH)) return altErr();   
    const r = parseAltBReq(altBuf.subarray(58));
    if (!r) return;                                 
    if (r.bad) return altErr();
    altBuf = Buffer.alloc(0);
    clearTimeout(hsTimer);
    dial(r.addr, r.port, { ack: false, lead: r.rest });         
  };

  
  
  const hexish = (b) => {
    for (const c of b) {
      if (!((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66) || c === 0x0d || c === 0x0a)) return false;
    }
    return true;
  };

  const altFeed = (data) => {
    try {
      altBuf = Buffer.concat([altBuf, data]);
      if (altBuf.length > MAX_BUFFER) return finish(1009, null);
      if (!altMode) {
        if (altBuf.length < 17) return;                     
        if (BIN_A_ON && KEY_A_BUF && altBuf.length >= 17 &&
          crypto.timingSafeEqual(altBuf.subarray(1, 17), KEY_A_BUF)) altMode = 'a';
        else if (BIN_B_ON && altBuf.length < 58 && hexish(altBuf.subarray(0, 58))) return;   
        else if (BIN_B_ON && altBuf.length >= 58 && altBuf[56] === 0x0d && altBuf[57] === 0x0a &&
          /^[0-9a-f]{56}$/i.test(altBuf.subarray(0, 56).toString('latin1'))) altMode = 'b';
        else return altErr();                               
      }
      if (altMode === 'a') altAStep();
      else altBStep();
    } catch { finish(1011, null); }
  };

  const step = () => {                                      
    if (dead || !hs.length) return;
    const h = parseHead(hs);
    if (!h) return;                                         
    if (h.bad) {                                            
      if (v2) send(frameOp(0x1, ERR_V2));
      return finish(1008, null);
    }
    hs = Buffer.alloc(0);
    clearTimeout(hsTimer);
    dial(h.addr, h.port, { lead: h.rest });
  };

  
  
  const doInit = (m) => {
    const p = m.payload;
    const hex32 = (s) => typeof s === 'string' && /^[0-9a-fA-F]{32}$/.test(s);
    const idb = p && hex32(p.id) ? Buffer.from(p.id, 'hex') : EMPTY;
    // Rejecting an unknown id must not be cheaper than rejecting a bad
    // target: resolve first for both, so the two failures cost the same and a
    // client cannot time the answer to learn whether its key was right.
    if (idb.length !== 16 || !crypto.timingSafeEqual(idb, ID)) {
      const h = p && p.target && p.target.host;
      const pt = p && p.target && p.target.port;
      const bail = () => { if (!dead) { send(frameOp(0x1, ERR_V2)); finish(4401, null); } };
      if (typeof h === 'string' && h && Number.isInteger(pt)) resolveTarget(h, pt, bail);
      else bail();
      return;
    }
    const host = p && p.target && p.target.host;
    const port = p && p.target && p.target.port;

    
    
    const wantPad = p && Number.isInteger(p.pad) && p.pad >= 128 && p.pad <= 65536 ? p.pad : 0;
    if (wantPad && v2 && !alt) padQ = wantPad;
    if (typeof host !== 'string' || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
      send(frameOp(0x1, ERR_BAD_MSG));
      return finish(4400, null);
    }

    

    resolveTarget(host, port, (err, ip) => {
      if (dead) return;
      if (err) { send(frameOp(0x1, ERR_V2)); return finish(4401, null); }
      inited = true;
      clearTimeout(hsTimer);
      send(frameOp(0x1, padQ ? ACK_PAD(padQ) : ACK_V2));   
      dial(ip, port, { ack: false });                        
    });
  };

  const protoMsg = (payload) => {                            
    if (payload.length > 8192) { send(frameOp(0x1, ERR_BAD_MSG)); finish(4400, null); return false; }
    let m;
    try { m = JSON.parse(payload.toString('utf8')); } catch { send(frameOp(0x1, ERR_BAD_MSG)); finish(4400, null); return false; }
    if (!m || typeof m.type !== 'string') { send(frameOp(0x1, ERR_BAD_MSG)); finish(4400, null); return false; }
    if (m.type === 'connection_init') {
      if (initCount++) { send(frameOp(0x1, ERR_TOO_MANY_INIT)); finish(4429, null); return false; }
      doInit(m);
      return true;
    }
    if (!inited) { send(frameOp(0x1, ERR_BAD_MSG)); finish(4400, null); return false; }
    if (m.type === 'ping') { send(frameOp(0x1, PONG_TEXT)); return true; }   
    if (m.type === 'pong') return true;
    if (m.type === 'complete') return true;                                 

    
    if (m.type === 'subscribe') {
      const id = typeof m.id === 'string' || typeof m.id === 'number' ? m.id : null;
      if (id !== null) { send(frameOp(0x1, SUB_ERR(id))); send(frameOp(0x1, SUB_DONE(id))); }
      return true;
    }
    send(frameOp(0x1, ERR_BAD_MSG));                                        
    finish(4400, null);
    return false;
  };

  const onData = (chunk) => {
    if (dead) return;
    lastIn = Date.now();
    STATS.bytesIn += chunk.length;                                      
    try {
      rx = Buffer.concat([rx, chunk]);
      if (rx.length > MAX_BUFFER) return finish(1009, null);          
      for (;;) {
        const f = readFrame(rx);
        if (!f) break;
        if (f.err) return finish(1002, null);                         
        rx = f.rest;
        if (f.op === 0x8) return finish(1000, null);
        if (f.op === 0x9) { send(frameOp(0xa, f.payload)); continue; } 
        if (f.op === 0xa) continue;
        if (f.op === 0x1) {                                   
          if (alt) continue;                                   
          if (!v2) return finish(1002, null);             
          if (!f.fin || frag.length) { send(frameOp(0x1, ERR_BAD_MSG)); return finish(4400, null); }   
          if (!protoMsg(f.payload)) return;
          continue;
        }
        if (f.op !== 0x2 && f.op !== 0x0) return finish(1002, null);
        let data;
        if (!f.fin || frag.length) {
          frag = Buffer.concat([frag, f.payload]);
          if (frag.length > MAX_FRAME) return finish(1009, null);
          if (!f.fin) continue;
          data = frag; frag = Buffer.alloc(0);
        } else data = f.payload;

        if (padQ > 0) {
          data = decUnit(data);
          if (!data) { send(frameOp(0x1, ERR_BAD_MSG)); return finish(4400, null); }
          if (!data.length) continue;                     
        }

        // payload arriving means the connection is in use: nominal cadence
        // from here
        lastData = Date.now();
        wake();

        if (alt) {
          if (up) upWrite(data);
          else if (dialing) {
            pre = Buffer.concat([pre, data]);
            if (pre.length > MAX_FRAME) return finish(1009, null);
          } else altFeed(data);
          if (dead) return;
          continue;
        }
        if (up) upWrite(data);
        else if (dialing) {
          pre = Buffer.concat([pre, data]);
          if (pre.length > MAX_FRAME) return finish(1009, null);
        } else if (v2) {
          
          send(frameOp(0x1, ERR_BAD_MSG));
          return finish(4400, null);
        } else {
          hs = Buffer.concat([hs, data]);                 
          if (hs.length > 65536) return finish(1002, null);
          step();
        }
        if (dead) return;
      }
    } catch {
      finish(1011, null);                       
    }
  };

  socket.on('data', onData);
  socket.on('timeout', () => finish(1000, null));
  socket.on('close', () => { dead = true; sessions.delete(socket); if (up) { try { up.destroy(); } catch {  } } clearTimeout(pingTimer); clearInterval(idleReap); clearTimeout(hsTimer); clearTimeout(outTimer); });
  socket.on('error', () => finish(1000, null));

  // Bytes that arrive in the same packet as the upgrade request land in `head`,
  // not in a later 'data' event. Feed them through now, otherwise the socket
  // just sits idle until HS_TIMEOUT tears it down.
  if (alt) {
    if (hs.length) { const b = hs; hs = EMPTY; altFeed(b); }
    // `head` holds raw client frames, not a decoded payload: it has to go
    // through the frame reader like every later chunk, or a client that writes
    // the upgrade request and its first frame in one packet is refused.
    if (!dead && rx.length) { const b = rx; rx = EMPTY; onData(b); }
  } else {
    step();
    if (!dead && rx.length) { const b = rx; rx = EMPTY; onData(b); }
  }
}

export const server = http.createServer({ keepAlive: false }, (req, res) => {
  try {
    const pname = reqPath(req.url);
    
    if (HEALTH_PATH) {
      if (pname === HEALTH_PATH) {
        try { res.socket.end(rawHealth()); } catch {  }
        return;
      }
    }
    if (PANEL) {
      if (pname === '/' || pname === '/healthz') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', connection: 'close' });
        return res.end(PANEL_PAGE);
      }
    }

    if (pname === null) { try { res.socket.end(raw404()); } catch {  } return; }
    STATS.requests++;
    const r = SITE.handle(pname, req.method, req.headers);
    if (!r) { try { res.socket.end(raw404()); } catch {  } return; }
    if (r.stream) { streamReply(res.socket, r, req.method); return; }
    const out = rawReply(r, req.method);
    STATS.bytesOut += out.length;
    try { res.socket.end(out); } catch {  }
  } catch { deny(req.socket, null); }
});

server.on('clientError', (_e, socket) => deny(socket, null));   

server.on('upgrade', (req, socket, head) => {
  try {
    socket.setNoDelay(true);
    let url;
    try { url = new URL(req.url, 'http://x'); } catch { return deny(socket, null); }   

    const key = req.headers['sec-websocket-key'];
    const ver = req.headers['sec-websocket-version'];
    const offered = String(req.headers['sec-websocket-protocol'] || '')
      .split(',').map((s) => s.trim()).filter(Boolean);

    const selected = WIRE2 ? offered.find((p) => SUBS.includes(p)) : null;

    
    
    const altOk = BIN_ON && offered.length === 0;
    const okPath = url.pathname === ENDPOINT;
    const okGate = WIRE2 ? (!!selected || altOk) : true;
    if (!okPath || !key || ver !== '13' || !okGate || sessions.size >= MAX_SESSIONS) return deny(socket, url.pathname);   

    
    let early = Buffer.alloc(0);
    if (!WIRE2 && url.searchParams.has('ed')) {
      const s = String(offered[offered.length - 1] || '').trim();
      if (s) early = Buffer.from(s.replace(/[^A-Za-z0-9+/=_-]/g, ''), 'base64');
    }

    const lines = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      'Sec-WebSocket-Accept: ' + acceptKey(key),
    ];
    if (selected) lines.push('Sec-WebSocket-Protocol: ' + selected);   
    socket.write(lines.join('\r\n') + '\r\n\r\n');

    session(socket, { early, head, v2: WIRE2 && !altOk, alt: altOk });
  } catch { deny(socket, null); }   
});

server.on('error', (e) => { log('[srv] listen error:', e.message); process.exit(1); });  

function tlsOptions() {
  const load = (v) => (/-----BEGIN /.test(v) ? v : fs.readFileSync(v));
  try {
    return { cert: load(TLS_CERT), key: load(TLS_KEY) };
  } catch (e) {
    console.error('[cfg] TLS_CERT / TLS_KEY could not be read: ' + (e?.message || e));
    process.exit(1);
  }
}

export function start() {
  saveState({ endpoint: ENDPOINT, secret: SECRET });
  if (!PROFILE_KEYS.includes(PROFILE)) {
    log('[warn] unknown PROFILE "' + PROFILE + '" - serving the nginx page instead; known: ' + PROFILE_KEYS.join(' '));
  }

  // One port, two protocols.
  //
  // When a platform edge or load balancer already terminates TLS, the request
  // arrives as plaintext HTTP and must not be wrapped again. When the port is
  // exposed directly, the request opens with a TLS ClientHello. A single
  // leading byte tells the two apart, so the same build serves both setups.
  let listener = server;
  if (TLS_ON) {
    const secure = tls.createServer(tlsOptions(), (s) => { server.emit('connection', s); });
    secure.on('tlsClientError', () => {  });
    secure.on('error', () => {  });
    listener = net.createServer((sock) => {
      // A client that connects and then says nothing must not hold a slot.
      const t = setTimeout(() => { try { sock.destroy(); } catch {  } }, HS_TIMEOUT);
      t.unref?.();
      sock.once('readable', () => {
        const b = sock.read(1);
        if (!b) return;
        clearTimeout(t);
        sock.unshift(b);
        if (b[0] === 0x16) secure.emit('connection', sock);
        else server.emit('connection', sock);
        // we paused implicitly by reading in paused mode; hand it back
        sock.resume();
      });
      sock.on('error', () => { try { sock.destroy(); } catch {  } });
    });
  }

  listener.listen(PORT, BIND, () => {
    log(`[srv] listening on ${BIND}:${PORT}`);
    log(`[srv] site=${PROFILE} transport=${TLS_ON ? 'tls' : 'http'}`);
    log('[srv] build=' + crypto.createHash('sha256').update(ID).digest('hex').slice(0, 8));
    // Secrets are environmental facts: they are never written to the log. What
    // an operator needs to hand a client is the link, so `--links` prints the
    // endpoint and node id and stops there.
    if (LINK_DUMP) {
      process.stderr.write('[links] endpoint = ' + ENDPOINT + '\n');
      process.stderr.write('[links] node id  = ' + uuidStr(ID) + '\n');
    }
    if (!env.SECRET) log('[warn] secret was generated for this run - set SECRET for a stable deployment');
  });
  return server;
}

const isMain = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  process.on('uncaughtException', (e) => { console.error('[fatal]', e?.message || e); process.exit(1); });
  process.on('unhandledRejection', (e) => { console.error('[fatal] rejection', e?.message || e); });
  start();
}
