#!/usr/bin/env node
// service entrypoint - configuration via environment variables (see DEPLOY.md)

import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

const env = process.env;
const bool = (v, d = false) => (v === undefined ? d : v === '1' || v === 'true');

const PORT = Number(env.PORT || 8080);
const BIND = env.BIND || '0.0.0.0';
const WIRE2 = bool(env.WIRE2, true);          
const QUIET = bool(env.QUIET, false);
const PANEL = bool(env.PANEL, false);             

const HEALTH_PATH = (env.HEALTH_PATH === undefined || env.HEALTH_PATH === '0') ? '' : String(env.HEALTH_PATH);
const HEALTH_BODY = env.HEALTH_BODY || '{"status":"ok"}';

const ENDPOINT = env.ENDPOINT || '/' + crypto.randomBytes(16).toString('hex');   
const SECRET = env.SECRET || crypto.randomBytes(32).toString('hex');
const ID_FROM_ENV = /^[0-9a-fA-F]{32}$/.test(env.NODE_ID || '');
const ID = ID_FROM_ENV
  ? Buffer.from(env.NODE_ID, 'hex')          
  : crypto.createHash('sha256').update(SECRET).digest().subarray(0, 16);          

const die = (msg) => { console.error('[cfg] ' + msg); process.exit(1); };
if (env.ENDPOINT !== undefined && !/^\/[A-Za-z0-9._~-]{1,200}$/.test(env.ENDPOINT)) {
  die('ENDPOINT must start with / and use only A-Za-z0-9._~- .');
}
if (env.SECRET !== undefined && !/^[!-~]{8,200}$/.test(env.SECRET)) {
  die('SECRET must be 8-200 printable ASCII characters without spaces.');
}
if (env.NODE_ID !== undefined && !ID_FROM_ENV) {
  die('NODE_ID must be 32 hex characters.');
}

const BIN_A_ON = bool(env.BIN_A, true);
const BIN_B_ON = bool(env.BIN_B, true);
const BIN_ON = BIN_A_ON || BIN_B_ON;
const hexKey = (s) => {
  const hex = String(s).replace(/-/g, '');
  return /^[0-9a-fA-F]{32}$/.test(hex) ? Buffer.from(hex, 'hex') : null;
};
const KEY_A_BUF = env.KEY_A_BUF === undefined ? ID : hexKey(env.KEY_A_BUF);
const KEY_A_STR = KEY_A_BUF
  ? (() => { const h = KEY_A_BUF.toString('hex'); return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`; })()
  : '';
const KEY_B_PW = env.KEY_B || SECRET;

const KEY_B_HASH = crypto.createHash('sha224').update(KEY_B_PW, 'utf8').digest();

if (env.KEY_A_BUF !== undefined && !KEY_A_BUF) {
  die('KEY_A_BUF must be a UUID (8-4-4-4-12) or 32 hex characters.');
}
if (env.KEY_B !== undefined && !/^[!-~]{1,200}$/.test(env.KEY_B)) {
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

const IDLE_TIMEOUT = Number(env.IDLE_TIMEOUT_MS !== undefined ? env.IDLE_TIMEOUT_MS : 600_000);
const IDLE_TICK = Math.max(1000, Math.min(15_000, Math.floor(Math.max(IDLE_TIMEOUT, 4000) / 4)));
const PING_MS = Number(env.PING_MS || 30_000);               
const DISCORD_TOKEN = env.DISCORD_TOKEN || '';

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

const SHELL = (env.SHELL === undefined ? 'nginx' : String(env.SHELL)).toLowerCase();
const SITE_DIR = env.SITE_DIR || (/^[a-z]+$/.test(SHELL) ? '' : SHELL);
const SERVER_BANNER = env.SERVER_BANNER === undefined ? 'nginx/1.24.0' : String(env.SERVER_BANNER);

const NGINX_INDEX = '<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n<style>\n' +
  'html { color-scheme: light dark; }\nbody { width: 35em; margin: 0 auto;\n' +
  'font-family: Tahoma, Verdana, Arial, sans-serif; }\n</style>\n</head>\n<body>\n' +
  '<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and\n' +
  'working. Further configuration is required.</p>\n\n<p>For online documentation and support please refer to\n' +
  '<a href="http://nginx.org/">nginx.org</a>.<br/>\nCommercial support is available at\n' +
  '<a href="http://nginx.com/">nginx.com</a>.</p>\n\n<p><em>Thank you for using nginx.</em></p>\n</body>\n</html>\n';
const SHELL_404 = '<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n' +
  '<center><h1>404 Not Found</h1></center>\r\n<hr><center>' + SERVER_BANNER + '</center>\r\n</body>\r\n</html>\r\n';

const MIME = {
  '.html': 'text/html', '.htm': 'text/html', '.css': 'text/css', '.js': 'application/javascript',
  '.mjs': 'application/javascript', '.json': 'application/json', '.txt': 'text/plain', '.xml': 'application/xml',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif',
  '.ico': 'image/x-icon', '.webp': 'image/webp', '.woff': 'font/woff', '.woff2': 'font/woff2', '.pdf': 'application/pdf',
};

function siteFile(pathname) {
  if (!SITE_DIR) return null;
  let rel;
  try { rel = decodeURIComponent(pathname).replace(/^\/+/, ''); } catch { return null; }
  if (rel === '') rel = 'index.html';
  if (rel.includes('\0') || rel.split('/').some((s) => s === '..')) return null;
  // F3: 先各自 resolve 再比较，SITE_DIR 是相对路径时也不会全员返回 null
  const base = path.resolve(SITE_DIR);
  const full = path.resolve(base, rel);
  if (full !== base && !full.startsWith(base + path.sep)) return null;
  try {
    const st = fs.statSync(full);
    const p = st.isDirectory() ? path.join(full, 'index.html') : full;
    const sz = fs.statSync(p).size;
    if (!sz || sz > (4 << 20)) return null;
    return { status: 200, type: MIME[path.extname(p).toLowerCase()] || 'application/octet-stream', body: fs.readFileSync(p) };
  } catch { return null; }
}

function shellResponse(pathname) {
  const f = siteFile(pathname);
  if (f) return f;
  if (SHELL === 'none') return null;
  if (SHELL === 'nginx' || SITE_DIR) {
    if (SHELL === 'nginx' && (pathname === '/' || pathname === '/index.html')) {
      return { status: 200, type: 'text/html', body: NGINX_INDEX };
    }
    return { status: 404, type: 'text/html', body: SHELL_404 };
  }
  return null;
}

function rawReply(r, method = 'GET') {
  const st = r.status === 200 ? 'OK' : r.status === 204 ? 'No Content' : r.status === 403 ? 'Forbidden' : 'Not Found';
  const len = Buffer.byteLength(r.body);
  const heads = [`HTTP/1.1 ${r.status} ${st}`];
  if (SERVER_BANNER && SHELL !== 'none') heads.push(`Server: ${SERVER_BANNER}`);
  heads.push(`Date: ${httpDate()}`, `Content-Type: ${r.type}`, `Content-Length: ${len}`, 'Connection: close');
  return Buffer.concat([Buffer.from(heads.join('\r\n') + '\r\n\r\n'),
    method === 'HEAD' ? Buffer.alloc(0) : Buffer.isBuffer(r.body) ? r.body : Buffer.from(r.body)]);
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
    const l = buf[22 + ext];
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
  return { addr, port, rest: b.subarray(off + 2) };
}

const sessions = new Set();

function deny(socket, pathname = null) {       
  try { socket.end(denyBytes(pathname)); } catch {  }   
  setTimeout(() => { try { socket.destroy(); } catch {  } }, 1000).unref?.();
}

const denyBytes = (pathname) => {
  const r = pathname === null ? null : shellResponse(pathname);
  return r ? rawReply(r) : raw404();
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
  let outBlocked = false;      // socket 写缓冲已过 HWM，等 drain
  let upPaused = false;        // 因 socket 饱和而暂停读 up

  sessions.add(socket);
  if (alt) {

    
    socket.setKeepAlive(true, 60_000);
  } else if (IDLE_TIMEOUT > 0) socket.setTimeout(IDLE_TIMEOUT);    
  socket.setNoDelay(true);                                  

  
  
  let lastIn = Date.now();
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
    clearInterval(pinger);
    clearInterval(idleReap);
    clearTimeout(hsTimer);
    clearTimeout(outTimer);
  };

  const send = (buf) => {
    if (dead) return true;
    try { return socket.write(buf); } catch { finish(1006); return true; }
  };

  const pauseUp = () => { if (up && !upPaused && !up.destroyed) { upPaused = true; try { up.pause(); } catch {  } } };
  const resumeUp = () => { if (up && upPaused && !up.destroyed) { upPaused = false; try { up.resume(); } catch {  } } };

  // 出站：socket.write 返回 false 就把 up 读端停住，剩余未写出的数据留在 outBuf，socket drain 后再续
  const outFlush = () => {
    outTimer = null;
    if (dead || !outBuf.length) return;
    const data = outBuf;
    outBuf = Buffer.alloc(0);
    if (padQ <= 0) {
      if (!send(frame(data))) { outBlocked = true; pauseUp(); }
      return;
    }
    for (let off = 0; off < data.length;) {
      const n = Math.min(data.length - off, randChunk(padQ));
      const ok = send(frame(encUnit(data.subarray(off, off + n), padQ)));
      off += n;
      if (!ok) {
        if (off < data.length) outBuf = data.subarray(off);   // 没写出的部分留着，drain 后继续
        outBlocked = true;
        pauseUp();
        return;
      }
    }
  };
  const outWrite = (d) => {
    if (dead || !d || !d.length) return;
    if (padQ <= 0) {
      if (outBlocked) { outBuf = outBuf.length ? Buffer.concat([outBuf, d]) : d; return; }
      if (!send(frame(d))) { outBlocked = true; pauseUp(); }
      return;
    }
    outBuf = outBuf.length ? Buffer.concat([outBuf, d]) : d;
    if (outBlocked) return;                                  // socket 还没 drain，先攒着
    if (outBuf.length >= padQ * 16) { outFlush(); return; }   
    if (!outTimer) { outTimer = setTimeout(outFlush, COALESCE_MS); outTimer.unref?.(); }
  };

  socket.on('drain', () => {
    if (dead) return;
    outBlocked = false;
    resumeUp();
    if (outBuf.length && !outTimer) { outTimer = setTimeout(outFlush, COALESCE_MS); outTimer.unref?.(); }
  });

  // 入站：up.write 返回 false 就暂停读 socket，up drain 后再恢复（不丢字节，因为数据已经进了 up 的写缓冲）
  const upWrite = (d) => {
    if (!up || !d || !d.length) return;
    try {
      if (up.write(d) === false && !socket.isPaused()) socket.pause();
    } catch { finish(1006); }
  };

  
  const upErr = v2
    ? () => { send(frameOp(0x1, ERR_UNAVAIL)); finish(1011, null); }
    : () => finish(1002, null);
  
  const hsTimer = setTimeout(() => {
    if (v2) { send(frameOp(0x1, ERR_INIT_TIMEOUT)); return finish(4408, null); }
    finish(1002, null);
  }, HS_TIMEOUT);

  

  const pinger = alt ? null : setInterval(() => {
    if (dead) return;
    if (v2 ? !inited : !up) return;
    send(v2 ? frameOp(0x1, PING_TEXT) : frameOp(0x9, EMPTY));
  }, PING_MS);
  pinger?.unref?.();

  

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
        if (lead && lead.length) up.write(lead);
        if (pre.length) { const p = pre; pre = Buffer.alloc(0); upWrite(p); }
      });
      up.on('data', outWrite);   
      up.on('drain', () => { if (!dead) { try { socket.resume(); } catch {  } } });
      up.on('error', upErr);
      up.on('close', () => finish(1000, null));
    });
  };

  
  const altErr = () => finish(1002, null);          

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
    dial(r.addr, r.port, { ackBytes: Buffer.from([0x00]), lead: r.rest });         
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
        if (BIN_A_ON && crypto.timingSafeEqual(altBuf.subarray(1, 17), KEY_A_BUF)) altMode = 'a';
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
    if (idb.length !== 16 || !crypto.timingSafeEqual(idb, ID)) {
      send(frameOp(0x1, ERR_V2));
      return finish(4401, null);
    }
    const host = p && p.target && p.target.host;
    const port = p && p.target && p.target.port;

    
    
    const wantPad = p && Number.isInteger(p.pad) && p.pad >= 128 && p.pad <= 65536 ? p.pad : 0;
    if (wantPad && v2 && !alt) padQ = wantPad;
    if (typeof host !== 'string' || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
      send(frameOp(0x1, ERR_V2));                       
      return finish(4401, null);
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
  socket.on('close', () => { dead = true; sessions.delete(socket); if (up) { try { up.destroy(); } catch {  } } clearInterval(pinger); clearInterval(idleReap); clearTimeout(hsTimer); clearTimeout(outTimer); });
  socket.on('error', () => finish(1000, null));

  step();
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

    const shell = pname === null ? null : shellResponse(pname);
    try { res.socket.end(shell ? rawReply(shell, req.method) : raw404()); } catch {  }   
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

async function startDiscord() {
  if (!DISCORD_TOKEN) { log('[bot] no token configured - api only'); return; }
  let discord;
  try { discord = await import('discord.js'); } catch { log('[bot] discord.js not installed - api only'); return; }
  const { Client, GatewayIntentBits, REST, Routes, SlashCommandBuilder } = discord;
  const client = new Client({ intents: [GatewayIntentBits.Guilds] });
  client.on('error', (e) => log('[bot] gateway error:', e?.message || e));       
  client.once('ready', async (c) => {
    log(`[bot] online as ${c.user.tag}`);
    try {
      const rest = new REST().setToken(DISCORD_TOKEN);
      await rest.put(Routes.applicationCommands(c.application.id), {            
        body: [new SlashCommandBuilder().setName('ping').setDescription('pong')],
      });
    } catch (e) { log('[bot] command registration failed:', e.message); }
  });
  client.on('interactionCreate', async (i) => {
    try { if (i.isChatInputCommand() && i.commandName === 'ping') await i.reply('pong'); }
    catch {  }
  });
  client.login(DISCORD_TOKEN).catch((e) => log('[bot] login failed:', e.message));
}

server.on('error', (e) => { log('[srv] listen error:', e.message); process.exit(1); });  

export function start() {
  server.listen(PORT, BIND, () => {
    log(`[srv] listening on ${BIND}:${PORT}`);
    
    log('[srv] node=' + crypto.createHash('sha256').update(ID).digest('hex').slice(0, 8));
    if (bool(env.SHOW_KEYS, false)) {
      console.log('[srv] endpoint = ' + ENDPOINT);
      console.log('[srv] secret   = ' + SECRET);
      console.log('[srv] node id  = ' + ID.toString('hex') + (ID_FROM_ENV ? ' (from NODE_ID)' : ' (derived from secret)'));
      if (BIN_A_ON) console.log('[srv] key A    = ' + KEY_A_STR);
      if (BIN_B_ON) console.log('[srv] key B    = ' + KEY_B_PW);
    }
    if (BIND === '0.0.0.0') log('[warn] BIND=0.0.0.0 - port reachable on every interface; put it behind TLS for production (see DEPLOY.md)');
    if (!env.SECRET) log('[warn] secret was generated for this run - it changes on restart; set it in the environment for a stable deployment');
    startDiscord();
  });
  return server;
}

const isMain = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  process.on('uncaughtException', (e) => { console.error('[fatal]', e?.message || e); process.exit(1); });
  process.on('unhandledRejection', (e) => { console.error('[fatal] rejection', e?.message || e); });
  start();
}
