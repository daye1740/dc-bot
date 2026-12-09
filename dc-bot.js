#!/usr/bin/env node
/**
 * dc-bot 2.4 —— Discord bot 外壳 + 面板中继（单进程 / 单端口）
 *
 * 本轮只做三件事，行号处带 #[v4-*] 标注：
 *   v4-1 = 失败路径去掉自制错误帧：协议里没有 connection_error 这条报文，鉴权/策略拒绝一律
 *          close 4403 + 原因串，init 超时 4408、重复 init 4429、非法报文 4400。
 *          握手层与真服务端的状态机逐条对齐：101 之后只有 ack / ping / 隧道二进制三种帧。
 *   v4-2 = HTTP 面合规：HEAD 只回头不回体（RFC 9110）；畸形请求回 400 而不是 404
 *          （语法层错误与路径层错误分开，仍然与路径无关，所以没有路径预言机）。
 *   v4-3 = 环境变量改名：dashboard 的 env 页是给人看的，STEALTH / RELAY_KEY 这类名字
 *          等于把用途写在标签上。新名 MODE / PANEL_ROUTE / APP_HASH / APP_ID / APP_ACK /
 *          CHANNELS，旧名保留为别名（老部署不用改），启动时提示一次。
 *
 * 历史：2.3 = init 门 + 协议层心跳 + 44xx 关门码 + 404 补 Date；2.2 = 定长定拍心跳；
 *       2.1 = 配置错大声死 / 空闲只认入向字节 / DNS 任一地址不合规即拒。
 *
 * 注意 wire 变更：2.4 与 2.0–2.3 不兼容（错误帧换成 close 原因串），服务端与
 * relay-client.js 必须同版本配对。要连老客户端请用 MODE=legacy（v1 wire，可识别）。
 *
 * 运行：
 *   node dc-bot.js                     # 默认 app 模式，随机路径/密钥打印在 stdout
 *   PANEL_ROUTE=/deadbeef.js APP_HASH=xxx node dc-bot.js
 * 依赖：无（discord.js 可选，缺了也能只当中继跑）
 */

import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

/* ------------------------------------------------------------------ 配置 */

const env = process.env;
const bool = (v, d = false) => (v === undefined ? d : v === '1' || v === 'true');

// #[v4-3] 环境变量名要读起来像普通应用配置 —— 平台 dashboard 的 env 页是给人看的，
// STEALTH / RELAY_KEY 这种名字等于在标签上写明用途。新名优先，旧名保留为别名
// （老部署不用改），启动时统一提示一次。
const pick = (...names) => {
  for (const n of names) if (env[n] !== undefined) return { name: n, value: env[n] };
  return { name: null, value: undefined };
};
const R_PATH = pick('PANEL_ROUTE', 'RELAY_PATH');
const R_HASH = pick('APP_HASH', 'RELAY_KEY');
const R_ID = pick('APP_ID', 'RELAY_ID_HEX');
const R_MODE = pick('MODE', 'STEALTH');
const R_ACK = pick('APP_ACK', 'STEALTH_ACK');
const R_CHAN = pick('CHANNELS', 'SUBPROTO');
const NEW_NAMES = new Set(['PANEL_ROUTE', 'APP_HASH', 'APP_ID', 'MODE', 'APP_ACK', 'CHANNELS']);
const LEGACY_NAMES = [R_PATH, R_HASH, R_ID, R_MODE, R_ACK, R_CHAN]
  .filter((r) => r.name && !NEW_NAMES.has(r.name)).map((r) => r.name);

const PORT = Number(env.PORT || 8080);
const BIND = env.BIND || '0.0.0.0';
const MODE = String(R_MODE.value === undefined ? 'app' : R_MODE.value).toLowerCase();
const STEALTH = !(MODE === 'legacy' || MODE === 'compat' || MODE === '0' || MODE === 'false' || MODE === 'off');  // #[S1]
const QUIET = bool(env.QUIET, false);
const PANEL = bool(env.PANEL, false);             // #[S5] 默认关：伪装页本身也是指纹

const RELAY_PATH = R_PATH.value !== undefined ? R_PATH.value : '/' + crypto.randomBytes(16).toString('hex');   // #[H3]
const RELAY_KEY = R_HASH.value !== undefined ? R_HASH.value : crypto.randomBytes(32).toString('hex');
const ID_FROM_ENV = /^[0-9a-fA-F]{32}$/.test(R_ID.value || '');
const ID = ID_FROM_ENV
  ? Buffer.from(R_ID.value, 'hex')                // #[F11] 兼容 v1 客户端的固定 id
  : crypto.createHash('sha256').update(RELAY_KEY).digest().subarray(0, 16);          // #[F11] 任意 key 都能用

// #[F12] 配置错要大声。旧版的坑：APP_ID 不是 32 位 hex 会被静默忽略、hash 打错一个字符
// 只会派生另一个 id，两端表现都是"统一 404"，没有任何提示。这里宁可直接死。
const die = (msg) => { console.error('[cfg] ' + msg); process.exit(1); };
if (R_PATH.value !== undefined && !/^\/[A-Za-z0-9._~-]{1,200}$/.test(R_PATH.value)) {
  die(`PANEL_ROUTE 必须以 / 开头、只含 A-Za-z0-9._~-（收到 ${JSON.stringify(R_PATH.value)}）。例：PANEL_ROUTE=/deadbeef.js`);
}
if (R_HASH.value !== undefined && !/^[!-~]{8,200}$/.test(R_HASH.value)) {
  die(`APP_HASH 必须是 8-200 个可打印 ASCII、不含空格（收到 ${String(R_HASH.value).length} 字符）。`);
}
if (R_ID.value !== undefined && !ID_FROM_ENV) {
  die(`APP_ID 必须是 32 位 hex（收到 ${JSON.stringify(R_ID.value)}）—— 形状不对时旧版会静默改用派生 id，两端就对不上了。`);
}

// #[S2] 只回显白名单里的"像个真协议"的 token，绝不回显客户端塞进来的裸 blob
const SUBS = (R_CHAN.value || 'graphql-transport-ws,graphql-ws,mqtt,echo')
  .split(',').map((s) => s.trim()).filter(Boolean);
// #[S3] 拨通后回的应用层帧（模仿 graphql-ws 的 connection_ack），legacy 模式用 v1 的 \0\0
const ACK_STEALTH = R_ACK.value !== undefined ? Buffer.from(R_ACK.value) : Buffer.from('{"type":"connection_ack"}');
const ACK_COMPAT = Buffer.from([0, 0]);
// #[v4-1] 失败路径不再发任何自制错误帧。真服务端的失败只有一种表现：带原因串的 close。
// 鉴权/策略 → 4403 Forbidden；init 超时 → 4408；重复 init → 4429；非法报文 → 4400；
// 上游不可用 → 1011。旧版的 `{"type":"connection_error",…}` 是另一套老协议（subscriptions-
// transport-ws）的报文，出现在这个 subprotocol 下等于自报"我不是这个协议"，已删除。
const CLOSE_REASON = {
  4400: 'Invalid message received',
  4403: 'Forbidden',
  4408: 'Connection initialisation timeout',
  4429: 'Too many initialisation requests',
  1011: 'Service unavailable',
};
// #[S6b] 心跳进协议层：保活是 {"type":"ping"} 文本消息、对端回 {"type":"pong"}。
const PING_TEXT = Buffer.from('{"type":"ping"}');
const PONG_TEXT = Buffer.from('{"type":"pong"}');

// #[H2] 目标策略：默认禁内网 / 环回 / 链路本地 + 危险端口
const ALLOW_LOOPBACK = bool(env.ALLOW_LOOPBACK, false);
const ALLOW_PRIVATE = bool(env.ALLOW_PRIVATE, false);
const DENY_PORTS = new Set((env.DENY_PORTS ||
  '22,23,25,110,143,445,512,513,514,1433,1521,3306,3389,5432,5900,6379,9200,9300,11211,2375,2376,27017'
).split(',').map((s) => Number(s.trim())).filter((n) => Number.isInteger(n)));

const MAX_FRAME = Number(env.MAX_FRAME || 1 << 20);          // #[H4] 单帧上限 1 MiB
const MAX_BUFFER = Number(env.MAX_BUFFER || 4 << 20);        // #[H4] 未成帧缓冲上限
const MAX_SESSIONS = Number(env.MAX_SESSIONS || 256);
const HS_TIMEOUT = Number(env.HS_TIMEOUT_MS || 10_000);      // #[H6] 握手超时
// #[H6]/[F13] 空闲回收：0 或负数 = 关闭。语义是"对端有没有来过字节"，见 session() 里的 idleReap。
const IDLE_TIMEOUT = Number(env.IDLE_TIMEOUT_MS !== undefined ? env.IDLE_TIMEOUT_MS : 600_000);
const IDLE_TICK = Math.max(1000, Math.min(15_000, Math.floor(Math.max(IDLE_TIMEOUT, 4000) / 4)));
const PING_MS = Number(env.PING_MS || 30_000);               // #[S6] 假心跳
const DISCORD_TOKEN = env.DISCORD_TOKEN || '';

const NOT_FOUND = '<!doctype html><html><head><meta charset="utf-8"><title>404 Not Found</title></head>' +
  '<body><h1>404 Not Found</h1></body></html>';
const BAD_REQUEST = '<!doctype html><html><head><meta charset="utf-8"><title>400 Bad Request</title></head>' +
  '<body><h1>400 Bad Request</h1></body></html>';
// #[S5] 全站唯一一种失败响应：HTTP 与 upgrade 逐字节相同，消灭"两种 404 形状"这个路径探针。
// #[S7] 版本 2.2 的 404 缺 Date —— Node 的 http 服务器会给每个响应自动补 Date，真实站点的
// 404 也必带（RFC 9110 要求 origin 发 Date）。原来用 socket.end() 绕过 Node 这条默认行为，
// "不带 Date 的 404"本身就是硬指纹。这里按秒缓存补上。
let dateMemo = { at: 0, s: '' };
const httpDate = () => {
  const t = Math.floor(Date.now() / 1000);
  if (dateMemo.at !== t) dateMemo = { at: t, s: new Date(t * 1000).toUTCString() };
  return dateMemo.s;
};
// #[v4-2] HEAD 只回头不回体（RFC 9110 / 9112）：Content-Length 仍然是 GET 会发的那个值。
const raw404 = (headOnly = false) => Buffer.from(
  'HTTP/1.1 404 Not Found\r\n' +
  `Date: ${httpDate()}\r\n` +
  'Content-Type: text/html; charset=utf-8\r\n' +
  `Content-Length: ${Buffer.byteLength(NOT_FOUND)}\r\n` +
  'Connection: close\r\n\r\n' + (headOnly ? '' : NOT_FOUND));

// #[S5] 若开 PANEL：页面文字也要中性 —— "bot panel / managed instance" 本身就是指纹
const PANEL_PAGE = '<!doctype html><html lang="en"><head><meta charset="utf-8">' +
  '<title>status</title></head><body><h1>Service status</h1>' +
  '<p>Operational</p></body></html>';

const log = (...a) => { if (!QUIET) console.log(...a); };

/* ------------------------------------------------------- 目标地址策略 (H2) */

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
  if (s.includes('.')) {                                  // 内嵌 IPv4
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

/** 返回 null=可放行，否则返回拒绝原因 */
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

/** #[H2] 地址清单里第一条不合规的（多记录 DNS、劫持记录都归它管）；全部合规返回 null */
export function firstBlocked(addrs, port) {
  for (const a of addrs) {
    const why = blockedReason(a, port);
    if (why) return { address: a, why };
  }
  return null;
}

/** 先解析再做策略判定，防 DNS rebinding 指向内网 */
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
    if (bad) return cb(new Error('blocked-by-policy:' + bad.address));  // #[H2] 任一地址不合规即不连
    cb(null, list[0].address, list[0].family);   // #[H2] 连被审过的字面 IP，绝不把主机名再交给 net.connect
  });
}

/* ------------------------------------------------------------- WS 帧编解码 */

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const acceptKey = (k) => crypto.createHash('sha1').update(k + WS_GUID).digest('base64');

const EMPTY = Buffer.alloc(0);        // #[S6] 心跳负载：空 —— 定长，不随节拍变化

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

/** 返回 null=还要等；{err}=协议/超限；否则 {op,fin,payload,rest} */
export function readFrame(b, max = MAX_FRAME) {
  if (b.length < 2) return null;
  const op = b[0] & 0x0f, fin = !!(b[0] & 0x80), masked = !!(b[1] & 0x80);
  let len = b[1] & 0x7f, off = 2;
  if (len === 126) { if (b.length < 4) return null; len = b.readUInt16BE(2); off = 4; }
  else if (len === 127) {
    if (b.length < 10) return null;
    const big = b.readBigUInt64BE(2);
    if (big > BigInt(max)) return { err: 'too-large' };      // #[H4] 声明超大帧立刻拒绝，不再无界缓冲
    len = Number(big); off = 10;
  }
  if (len > max) return { err: 'too-large' };                // #[H4]
  if (!masked && op !== 0x8) return { err: 'unmasked' };     // #[F9] RFC6455：客户端必须掩码
  const moff = off + (masked ? 4 : 0);
  if (op >= 0x8 && len > 125) return { err: 'bad-control' }; // #[F8] 控制帧长度约束
  if (b.length < moff + len) return null;
  const payload = Buffer.from(b.subarray(moff, moff + len));
  if (masked) {
    const m = b.subarray(off, moff);
    for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3];
  }
  return { op, fin, payload, rest: b.subarray(moff + len) };
}

/* -------------------------------------------------------- 私有握手 (原样保留) */
// [ver:1][id:16][ext-len:1][ext:N][cmd:1][port:2][kind:1][addr]
// kind 1 = 4 字节 v4；kind 2 = len(1)+域名；kind 3 = 16 字节 v6；cmd 1 = stream
export function parseHead(buf) {
  if (buf.length < 19) return null;
  if (!crypto.timingSafeEqual(buf.subarray(1, 17), ID)) return { bad: true };  // #[F10] 恒定时间比较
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

/** 打包一个握手头（客户端也要用，所以导出） */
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

/* ------------------------------------------------------------------ 会话层 */

const sessions = new Set();

function deny(socket) {                       // #[S5] 唯一失败形状
  try { socket.end(raw404()); } catch { /* ignore */ }   // #[F18] end 而非 destroy：先把字节冲出去
  setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } }, 1000).unref?.();
}

function session(socket, { early, head, stealth }) {
  let dead = false;
  let rx = head && head.length ? head : Buffer.alloc(0);   // #[H5] upgrade 的第三个参数不再丢弃
  let hs = early && early.length ? early : Buffer.alloc(0);
  let frag = Buffer.alloc(0);
  let up = null;
  let dialing = false;
  let pre = Buffer.alloc(0);
  let inited = !stealth;                          // #[S2b] stealth：收到合法 connection_init 才算就绪
  let initCount = 0;

  sessions.add(socket);
  if (IDLE_TIMEOUT > 0) socket.setTimeout(IDLE_TIMEOUT);    // #[H6] 兜底：实测读写都会重置它，所以"我方持续发心跳"时它永不响 —— 这正是要自己计时器的原因
  socket.setNoDelay(true);                                  // #[F15]

  // #[F13] 真正的空闲判定：只认"收到对端字节"。假心跳是我往外写，不算对端活着；
  // 对端回 pong 才算（心跳续命），半死不答的会话到 IDLE_TIMEOUT 被回收。
  // 实测依据：连发 100ms 心跳、对端零入向时 socket 计时器全程不响，只有这里会回收（REAP idle=2953ms）。
  let lastIn = Date.now();
  const idleReap = IDLE_TIMEOUT > 0 ? setInterval(() => {
    if (dead) return;
    if (Date.now() - lastIn > IDLE_TIMEOUT) finish(1000, null);
  }, IDLE_TICK) : null;
  idleReap?.unref?.();

  const finish = (code, reason) => {
    if (dead) return;
    dead = true;
    sessions.delete(socket);
    // #[v4-1] 关门码自带原因串（CLOSE_REASON）；以前只发码、reason 空串，也是"不像真服务端"的一处
    const why = reason === undefined ? CLOSE_REASON[code] : reason;
    try { socket.end(closeFrame(code, why)); } catch { /* ignore */ }
    setTimeout(() => { try { socket.destroy(); } catch { /* ignore */ } }, 800).unref?.();
    if (up) { try { up.destroy(); } catch { /* ignore */ } }
    clearInterval(pinger);
    clearInterval(idleReap);
    clearTimeout(hsTimer);
  };

  const send = (buf) => { if (!dead) { try { socket.write(buf); } catch { finish(1006); } } };

  // #[v4-1] 上游失败与协议层拒绝分开：连不上/被拒的目标 → 1011，认证与目标策略 → 4403。
  // 两个分支都只发 close，不发任何消息帧。
  const upErr = stealth
    ? () => finish(1011)
    : () => finish(1002, null);
  // #[H6]/[S2b] 握手超时：stealth 用真协议自己的 4408
  const hsTimer = setTimeout(() => {
    if (stealth) return finish(4408);
    finish(1002, null);
  }, HS_TIMEOUT);

  // #[S6a]/[S6b] 心跳 = 固定节拍 + 恒定内容。stealth 发协议层 {"type":"ping"} 文本消息
  //（真 graphql-transport-ws 的保活形态），v1 兼容模式仍发空负载控制帧 ping。
  // 2.1 那版"随机长度 + 25% 随机跳过"是两个独立指纹，已去掉。
  const pinger = setInterval(() => {
    if (dead) return;
    if (stealth ? !inited : !up) return;
    send(stealth ? frameOp(0x1, PING_TEXT) : frameOp(0x9, EMPTY));
  }, PING_MS).unref?.();

  // #[S2b] 拨号独立出来：stealth（init 消息触发）与 v1（私有握手头触发）两条 wire 共用。
  // ack 的时机：stealth 在策略通过后立刻发（ackEarly），v1 仍等 connect 成功再推 \0\0（保持 v1 语义）。
  const dial = (addr, port, { ack = true, lead = EMPTY, ackEarly = false } = {}) => {
    dialing = true;
    resolveTarget(addr, port, (err, host, family) => {       // #[H2]
      if (dead) return;
      if (err) {
        dialing = false;
        if (stealth) return finish(4403);          // #[v4-1] 策略拒绝 = Forbidden，只发 close
        return finish(1008, null);
      }
      // #[v4-1] ack 的含义是"这条连接我接了"。策略与解析都过了才发，否则会出现
      // "先 ack 再 close" 的时序，客户端那边的 SOCKS 还会先回一个成功的 CONNECT。
      // #[v4-1] 协议消息走 TEXT 帧（二进制帧是隧道数据）—— 1.x 里这条路径没被走过，
      // 老的 `frame()` 会给 ack 套上 0x2，客户端按协议解析就会把它当数据丢掉
      if (ack && ackEarly) send(stealth ? frameOp(0x1, ACK_STEALTH) : frameOp(0x2, ACK_COMPAT));
      up = net.connect({ host, port, family });
      const ct = setTimeout(() => { if (dialing) { try { up.destroy(); } catch { /* ignore */ } upErr(); } }, HS_TIMEOUT);  // #[F6] connect 静默丢包也要有超时
      ct.unref?.();
      up.on('connect', () => {
        clearTimeout(ct);
        dialing = false;
        if (ack && !ackEarly) send(stealth ? frameOp(0x1, ACK_STEALTH) : frameOp(0x2, ACK_COMPAT));   // #[S3] v1 的 ack 在这里发
        if (lead && lead.length) up.write(lead);
        if (pre.length) { up.write(pre); pre = Buffer.alloc(0); }
      });
      up.on('data', (d) => {
        if (dead) return;
        let ok = true;
        try { ok = socket.write(frame(d)); } catch { finish(1006); return; }
        // #[BP] 背压：socket 写不动（write 返回 false）就停读上游，等对端 socket drain 再 resume。
        // 没有这一步，上游持续读、下游持续堆，背压无处传递 —— 大块转发时整段数据都堆在
        // socket 的写缓冲里（进程内存跟着涨），对端慢一点时尤其明显。
        if (!ok) { up.pause(); socket.once('drain', () => { if (!dead && !up.destroyed) up.resume(); }); }
      });
      up.on('error', upErr);
      up.on('close', () => finish(1000, null));
    });
  };

  const step = () => {                                      // v1 语义：私有握手头装在数据帧里
    if (dead || !hs.length) return;
    const h = parseHead(hs);
    if (!h) return;                                         // 继续等
    if (h.bad) {                                            // #[v4-1] 像真服务端的鉴权拒绝
      if (stealth) return finish(4403);
      return finish(1008, null);
    }
    hs = Buffer.alloc(0);
    clearTimeout(hsTimer);
    dial(h.addr, h.port, { lead: h.rest });
  };

  // #[S2b] init 门：101 之后不 ack、不拨号，先等 {"type":"connection_init"}。
  // 认证材料（id）与目标都在它的 payload 里 —— 真 graphql-transport-ws 就是这个顺序，
  // 而 2.2 那版"101 一落地就推 ack"是任何真客户端都不会出现的时序。
  const doInit = (m) => {
    const p = m.payload;
    const hex32 = (s) => typeof s === 'string' && /^[0-9a-fA-F]{32}$/.test(s);
    const idb = p && hex32(p.id) ? Buffer.from(p.id, 'hex') : EMPTY;
    if (idb.length !== 16 || !crypto.timingSafeEqual(idb, ID)) return finish(4403);   // #[v4-1]
    const host = p && p.target && p.target.host;
    const port = p && p.target && p.target.port;
    if (typeof host !== 'string' || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
      return finish(4403);                                  // 与认证失败同形：不泄露"id 是对的"
    }
    inited = true;
    clearTimeout(hsTimer);
    // #[v4-1] ack 由 dial 在策略/解析通过后发：被拒的目标走 close 4403，不会先 ack 再关
    dial(host, port, { ackEarly: true });
  };

  const protoMsg = (payload) => {                            // 文本帧 = 协议层消息，隧道数据一律走二进制帧
    if (payload.length > 8192) { finish(4400); return false; }
    let m;
    try { m = JSON.parse(payload.toString('utf8')); } catch { finish(4400); return false; }
    if (!m || typeof m.type !== 'string') { finish(4400); return false; }
    if (m.type === 'connection_init') {
      if (initCount++) { finish(4429); return false; }
      doInit(m);
      return true;
    }
    if (!inited) { finish(4400); return false; }
    if (m.type === 'ping') { send(frameOp(0x1, PONG_TEXT)); return true; }   // 协议是双向的：客户端也能 ping 我们
    if (m.type === 'pong') return true;
    if (m.type === 'subscribe' || m.type === 'complete') return true;        // 真客户端的合法操作消息：静默忽略
    finish(4400);                                                            // 未知类型 = 非法消息
    return false;
  };

  const onData = (chunk) => {
    if (dead) return;
    lastIn = Date.now();                                      // #[F13] 对端来了字节 = 这一条还活着
    try {
      rx = Buffer.concat([rx, chunk]);
      if (rx.length > MAX_BUFFER) return finish(1009, null);          // #[H4]
      for (;;) {
        const f = readFrame(rx);
        if (!f) break;
        if (f.err) return finish(1002, null);                         // #[H4]/[F8]/[F9]
        rx = f.rest;
        if (f.op === 0x8) return finish(1000, null);
        if (f.op === 0x9) { send(frameOp(0xa, f.payload)); continue; } // #[F8] 正确回 pong
        if (f.op === 0xa) continue;
        if (f.op === 0x1) {                                   // #[S2b] 文本帧 = 协议层消息
          if (!stealth) return finish(1002, null);             // v1 wire 没有应用层
          if (!f.fin || frag.length) { finish(4400); return; }  // 协议消息不许分片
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
        if (up) {
          let ok = true;
          try { ok = up.write(data); } catch { finish(1006); return; }
          // #[BP] 上游写不动：停读对端，等上游 drain 再 resume（否则 rx 无界累积）
          if (!ok) { socket.pause(); up.once('drain', () => { if (!dead) socket.resume(); }); }
        }
        else if (dialing) {
          pre = Buffer.concat([pre, data]);
          if (pre.length > MAX_FRAME) return finish(1009, null);
        } else if (stealth) {
          // #[S2b] 没 init 就直接发隧道数据：真协议里属于非法消息（并且暴露"这不是个真客户端"）
          return finish(4400);
        } else {
          hs = Buffer.concat([hs, data]);                 // 握手也可能装在第一个数据帧里（v1 语义）
          if (hs.length > 65536) return finish(1002, null);
          step();
        }
        if (dead) return;
      }
    } catch {
      finish(1011, null);                       // #[H1] 任何异常只死这一条连接，不拖垮进程
    }
  };

  socket.on('data', onData);
  socket.on('timeout', () => finish(1000, null));
  socket.on('close', () => { dead = true; sessions.delete(socket); if (up) { try { up.destroy(); } catch { /* ignore */ } } clearInterval(pinger); clearInterval(idleReap); clearTimeout(hsTimer); });
  socket.on('error', () => finish(1000, null));

  step();
}

/* ------------------------------------------------------------------ HTTP 面 */

export const server = http.createServer({ keepAlive: false }, (req, res) => {
  try {
    // #[v4-2] HEAD 只回头不回体；真服务器不会在 HEAD 上写 body，这是最便宜的一条探针
    const headOnly = req.method === 'HEAD';
    if (PANEL) {
      const p = new URL(req.url, 'http://x').pathname;
      if (p === '/' || p === '/healthz') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', connection: 'close', 'content-length': Buffer.byteLength(PANEL_PAGE) });
        return res.end(headOnly ? undefined : PANEL_PAGE);
      }
    }
    // #[S5] 与其伪装，不如统一 404：与 upgrade 失败逐字节相同
    try { res.socket.end(raw404(headOnly)); } catch { /* ignore */ }   // #[F18]
  } catch { deny(req.socket); }
});

// #[v4-2] 畸形请求回 400：语法层错误与路径层错误分开才像真服务器（旧版一律 404）。
// 仍然与路径无关，所以没有路径预言机。
const raw400 = () => Buffer.from(
  'HTTP/1.1 400 Bad Request\r\n' +
  `Date: ${httpDate()}\r\n` +
  'Content-Type: text/html; charset=utf-8\r\n' +
  `Content-Length: ${Buffer.byteLength(BAD_REQUEST)}\r\n` +
  'Connection: close\r\n\r\n' + BAD_REQUEST);
server.on('clientError', (e, socket) => {
  // 对端已断（连接重置 / 半关闭）时不回字节，只回收
  if (!socket.writable || (e && (e.code === 'ECONNRESET' || e.code === 'EPIPE'))) { try { socket.destroy(); } catch { /* ignore */ } return; }
  try { socket.end(raw400()); } catch { try { socket.destroy(); } catch { /* ignore */ } }
});

server.on('upgrade', (req, socket, head) => {
  try {
    socket.setNoDelay(true);
    let url;
    try { url = new URL(req.url, 'http://x'); } catch { return deny(socket); }   // #[H1] 不再因 // 或 http://[::1 崩进程

    const key = req.headers['sec-websocket-key'];
    const ver = req.headers['sec-websocket-version'];
    const offered = String(req.headers['sec-websocket-protocol'] || '')
      .split(',').map((s) => s.trim()).filter(Boolean);

    const selected = STEALTH ? offered.find((p) => SUBS.includes(p)) : null;
    const okPath = url.pathname === RELAY_PATH;
    const okGate = STEALTH ? !!selected : true;      // #[S2] 非白名单 subprotocol → 与 404 同形
    if (!okPath || !key || ver !== '13' || !okGate || sessions.size >= MAX_SESSIONS) return deny(socket);

    // #[S2b] stealth 下 subprotocol 里不再承载任何数据，只做白名单协商；目标与认证走 101 之后的
    // connection_init。"往 subprotocol 里塞 payload"是代理圈用烂的模式，正是要消掉的痕迹。
    let early = Buffer.alloc(0);
    if (!STEALTH && url.searchParams.has('ed')) {
      const s = String(offered[offered.length - 1] || '').trim();
      if (s) early = Buffer.from(s.replace(/[^A-Za-z0-9+/=_-]/g, ''), 'base64');
    }

    const lines = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      'Sec-WebSocket-Accept: ' + acceptKey(key),
    ];
    if (selected) lines.push('Sec-WebSocket-Protocol: ' + selected);   // #[S2] 只回一个白名单 token
    socket.write(lines.join('\r\n') + '\r\n\r\n');

    session(socket, { early, head, stealth: STEALTH });
  } catch { deny(socket); }
});

/* ------------------------------------------------------------------ Discord */

async function startDiscord() {
  if (!DISCORD_TOKEN) { log('[bot] DISCORD_TOKEN 未设置 —— 仅中继模式'); return; }
  let discord;
  try { discord = await import('discord.js'); } catch { log('[bot] 未安装 discord.js —— 仅中继模式'); return; }
  const { Client, GatewayIntentBits, REST, Routes, SlashCommandBuilder } = discord;
  const client = new Client({ intents: [GatewayIntentBits.Guilds] });
  client.on('error', (e) => log('[bot] gateway error:', e?.message || e));       // #[H7] 不再因未监听 error 崩进程
  client.once('ready', async (c) => {
    log(`[bot] online as ${c.user.tag}`);
    try {
      const rest = new REST().setToken(DISCORD_TOKEN);
      await rest.put(Routes.applicationCommands(c.application.id), {            // #[F14]
        body: [new SlashCommandBuilder().setName('ping').setDescription('pong')],
      });
    } catch (e) { log('[bot] command registration failed:', e.message); }
  });
  client.on('interactionCreate', async (i) => {
    try { if (i.isChatInputCommand() && i.commandName === 'ping') await i.reply('pong'); }
    catch { /* #[F7] 过期交互不再变成 unhandledRejection */ }
  });
  client.login(DISCORD_TOKEN).catch((e) => log('[bot] login failed:', e.message));
}

/* ------------------------------------------------------------------ 启动 */

server.on('error', (e) => { log('[srv] listen error:', e.message); process.exit(1); });  // #[F16]

export function start() {
  server.listen(PORT, BIND, () => {
    log(`[srv] listening on ${BIND}:${PORT}`);
    // #[F12] 不含密钥的 id 指纹：QUIET 下也打，两端对不上时至少要能看出"是 id 不匹配"
    console.log('[srv] id#=' + crypto.createHash('sha256').update(ID).digest('hex').slice(0, 8));
    if (LEGACY_NAMES.length) console.log('[srv] 仍在用旧变量名（建议改用新名）：' + LEGACY_NAMES.join(', '));   // #[v4-3]
    if (!QUIET) {
      console.log('[srv] SECRET path=' + RELAY_PATH);
      console.log('[srv] SECRET key =' + RELAY_KEY + (STEALTH ? '' : '   (legacy 模式：v1 客户端可用)'));
      console.log('[srv] SECRET id  =' + ID.toString('hex') + (ID_FROM_ENV ? '   (来自 APP_ID)' : '   (sha256(APP_HASH) 派生：两端 hash 差一个字符，id 就完全不同)'));
      if (BIND === '0.0.0.0') log('[warn] BIND=0.0.0.0：明文端口对全网可见。要只在本地监听请 BIND=127.0.0.1 并在前面套 TLS（见 README）');
      if (R_HASH.value === undefined) log('[warn] APP_HASH 是本次随机生成的：重启即换，客户端要跟着改。生产请写进 env');
      if (!STEALTH) log('[warn] MODE=legacy：保持 v1 wire 兼容，但 subprotocol 早数据本身可被主动探测识别');
    }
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
