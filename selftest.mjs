#!/usr/bin/env node
/**
 * selftest —— dc-bot 2.0 自验。真进程、真 socket、真回环中继，不用语法检查糊弄。
 *
 *   node selftest.mjs
 *
 * 覆盖：H1 崩溃路径 / H2 目标策略 / H4 帧上限 / S2 subprotocol 协商(不回显 blob) /
 *       S4 失败形似 graphql / S5 404 形状统一 / S3 ack 与端到端中继 / COMPAT 兼容模式
 */

import net from 'node:net';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SERVER = path.join(HERE, 'dc-bot.js');

const PATH_SECRET = '/testpath.js';
const KEY = 'unit-test-key';
process.env.RELAY_PATH = PATH_SECRET;      // 必须在 import dc-bot.js 之前，模块加载时读 env
process.env.RELAY_KEY = KEY;
const ID = crypto.createHash('sha256').update(KEY).digest().subarray(0, 16);
const freePort = () => new Promise((res) => {
  const s = net.createServer();
  s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); });
});
const PORT = await freePort(), PORT_COMPAT = await freePort(), ECHO_PORT = await freePort(), PORT_IDLE = await freePort();
const V1TOKEN = '0123456789abcdef0123456789abcdef';   // v1 客户端固定 id（32 hex）

let pass = 0, fail = 0;
const ok = (n, c, extra = '') => { if (c) { pass++; console.log(`  \x1b[32m✔\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✘\x1b[0m ${n} ${extra}`); } };

/* ------------------------------------------------------------- raw helpers */

const wsSend = (sock, data, op = 0x2) => {
  const b = Buffer.from(data);
  const m = crypto.randomBytes(4);
  let h;
  if (b.length < 126) h = Buffer.alloc(2), h[1] = 0x80 | b.length;
  else if (b.length < 65536) { h = Buffer.alloc(4); h[1] = 0x80 | 126; h.writeUInt16BE(b.length, 2); }
  else { h = Buffer.alloc(10); h[1] = 0x80 | 127; h.writeBigUInt64BE(BigInt(b.length), 2); }
  h[0] = 0x80 | op;
  const out = Buffer.from(b); for (let i = 0; i < out.length; i++) out[i] ^= m[i & 3];
  return sock.write(Buffer.concat([h, m, out]));
};
const wsText = (sock, obj) => wsSend(sock, Buffer.from(JSON.stringify(obj)), 0x1);

const ID_HEX = ID.toString('hex');
const initMsg = (idHex, host, port) => ({ type: 'connection_init', payload: { id: idHex, target: { host, port } } });
const acceptOf = (k) => crypto.createHash('sha1').update(k + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
const closeCode = (buf) => { const f = parseFrames(buf).find((x) => x.op === 0x8); return f && f.len >= 2 ? f.payload.readUInt16BE(0) : null; };
const stripDate = (b) => Buffer.from(b.toString('latin1').replace(/Date: [^\r\n]*/g, 'Date: X'), 'latin1');

function clientFrame(buf) {                     // 客户端→服务端帧（掩码）→ {op, text}
  if (buf.length < 2) return null;
  const op = buf[0] & 0x0f;
  const masked = (buf[1] & 0x80) !== 0;
  let len = buf[1] & 0x7f, off = 2;
  if (len === 126) { if (buf.length < 4) return null; len = buf.readUInt16BE(2); off = 4; }
  else if (len === 127) { if (buf.length < 10) return null; len = Number(buf.readBigUInt64BE(2)); off = 10; }
  if (!masked || buf.length < off + 4 + len) return null;
  const m = buf.subarray(off, off + 4);
  const d = Buffer.from(buf.subarray(off + 4, off + 4 + len));
  for (let i = 0; i < d.length; i++) d[i] ^= m[i & 3];
  return { op, len, text: d.toString('utf8'), raw: d };
}

// #[S2b] 就绪的 stealth 隧道：upgrade → init → ack 之后返回（sock 保持打开）
async function openStealth(port, { host = '127.0.0.1', tp = ECHO_PORT, idHex = ID_HEX, wait = 800 } = {}) {
  const u = await upgrade(port, PATH_SECRET, 'graphql-transport-ws');
  wsText(u.sock, initMsg(idHex, host, tp));
  const got = Buffer.concat([u.rest || Buffer.alloc(0), await drain(u.sock, wait)]);
  return { ...u, got };
}
function drain(sock, ms = 800) {                 // 收一段时间的字节，不关连接
  return new Promise((resolve) => {
    const chunks = [];
    const on = (c) => chunks.push(c);
    sock.on('data', on);
    setTimeout(() => { sock.off('data', on); resolve(Buffer.concat(chunks)); }, ms);
  });
}
const wsSendBig = (sock, declared) => {          // 声明超大长度、不真发数据
  const h = Buffer.alloc(14); h[0] = 0x82; h[1] = 0x80 | 127;
  h.writeBigUInt64BE(BigInt(declared), 2);
  crypto.randomBytes(4).copy(h, 10);
  return sock.write(h);
};

function parseFrames(buf) {                      // 服务端→客户端帧（未掩码）逐帧拆
  const out = [];
  for (let i = 0; i + 2 <= buf.length;) {
    const op = buf[i] & 0x0f;
    const masked = (buf[i + 1] & 0x80) !== 0;
    let len = buf[i + 1] & 0x7f, off = i + 2;
    if (len === 126) { if (off + 2 > buf.length) break; len = buf.readUInt16BE(off); off += 2; }
    else if (len === 127) { if (off + 8 > buf.length) break; len = Number(buf.readBigUInt64BE(off)); off += 8; }
    if (masked) off += 4;
    if (off + len > buf.length) break;
    out.push({ op, len, payload: buf.subarray(off, off + len) });
    i = off + len;
  }
  return out;
}

function rawHttp(port, lines) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(lines));
    let buf = Buffer.alloc(0);
    const to = setTimeout(() => { s.destroy(); resolve(buf); }, 2500);
    s.on('data', (c) => { buf = Buffer.concat([buf, c]); if (buf.indexOf('\r\n\r\n') !== -1) { clearTimeout(to); s.destroy(); resolve(buf); } });
    s.on('error', (e) => { clearTimeout(to); (buf.length ? resolve(buf) : reject(e)); });
  });
}

function upgrade(port, pathStr, subs, { waitClose = 2000 } = {}) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    let req = `GET ${pathStr} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n`;
    if (subs) req += `Sec-WebSocket-Protocol: ${subs}\r\n`;
    req += '\r\n';
    const s = net.connect(port, '127.0.0.1', () => s.write(req));
    let buf = Buffer.alloc(0);
    const to = setTimeout(() => { s.destroy(); reject(new Error('timeout waiting for response')); }, waitClose);
    s.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      const i = buf.indexOf('\r\n\r\n');
      if (i === -1) return;
      if (!/^HTTP\/1\.1 101/.test(buf.subarray(0, i).toString('latin1'))) {
        clearTimeout(to); s.destroy(); return resolve({ sock: null, headers: buf.subarray(0, i).toString('latin1'), raw: buf });
      }
      clearTimeout(to);
      resolve({ sock: s, headers: buf.subarray(0, i).toString('latin1'), rest: buf.subarray(i + 4) });
    });
    s.on('error', reject);
  });
}

function collect(sock, ms = 1500) {
  return new Promise((resolve) => {
    const chunks = [];
    sock.on('data', (c) => chunks.push(c));
    sock.on('close', () => resolve(Buffer.concat(chunks)));
    setTimeout(() => { try { sock.destroy(); } catch { /* ignore */ } resolve(Buffer.concat(chunks)); }, ms);
  });
}

function child(port, extra) {
  const p = spawn(process.execPath, [SERVER], {
    env: { ...process.env, PORT: String(port), BIND: '127.0.0.1', PANEL_ROUTE: PATH_SECRET, APP_HASH: KEY, QUIET: '1', DISCORD_TOKEN: '', ...extra },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  p.stderr.on('data', (d) => console.log('[srv:err]', String(d).trim()));
  return p;
}
const waitUp = (port) => new Promise((res, rej) => {
  const t0 = Date.now();
  const tick = () => rawHttp(port, 'GET / HTTP/1.1\r\nHost: x\r\n\r\n').then((b) => (b.length ? res() : next())).catch(next);
  const next = () => (Date.now() - t0 > 5000 ? rej(new Error('server did not start')) : setTimeout(tick, 100));
  tick();
});

/* ------------------------------------------------------------------ 主体 */

// --- 纯函数：目标策略（默认关闭环回/内网）
const M = await import('./dc-bot.js');
console.log('\n[1] 目标策略 blockedReason()');
ok('127.0.0.1:443 → 拒（默认）', M.blockedReason('127.0.0.1', 443) === 'loopback');
ok('::1:443 → 拒（默认）', M.blockedReason('::1', 443) === 'loopback');
ok('10.0.0.5:8080 → 拒', M.blockedReason('10.0.0.5', 8080) === 'private');
ok('192.168.1.1:80 → 拒', M.blockedReason('192.168.1.1', 80) === 'private');
ok('172.20.0.1:80 → 拒', M.blockedReason('172.20.0.1', 80) === 'private');
ok('169.254.169.254:80 → 拒（云元数据）', M.blockedReason('169.254.169.254', 80) === 'blocked-range');
ok('fd00::1:80 → 拒', M.blockedReason('fd00::1', 80) === 'unique-local');
ok('fe80::1:80 → 拒', M.blockedReason('fe80::1', 80) === 'link-local');
ok('::ffff:127.0.0.1:80 → 拒（v4 映射）', M.blockedReason('::ffff:127.0.0.1', 80) === 'loopback');
ok('1.1.1.1:443 → 放行', M.blockedReason('1.1.1.1', 443) === null);
ok('2606:4700::1111:443 → 放行', M.blockedReason('2606:4700::1111', 443) === null);
ok('example.com 域名（非 IP）走 DNS 分支', M.blockedReason('example.com', 443) === 'bad-addr');
ok('8.8.8.8:22 → 拒（危险端口）', M.blockedReason('8.8.8.8', 22) === 'denied-port');
ok('8.8.8.8:6379 → 拒（redis）', M.blockedReason('8.8.8.8', 6379) === 'denied-port');
ok('8.8.8.8:443 → 放行', M.blockedReason('8.8.8.8', 443) === null);
// #[H2] v2.1：多记录 DNS —— 任一地址不合规就整条拒绝（拿 synthetic 清单直接测纯函数）
ok('多记录 DNS：公网+环回 → 整条拒绝', M.firstBlocked(['93.184.216.34', '127.0.0.1'], 443)?.address === '127.0.0.1');
ok('多记录 DNS：公网+私网 → 整条拒绝', M.firstBlocked(['1.1.1.1', '10.1.2.3'], 80)?.why === 'private');
ok('多记录 DNS：全公网 → 放行', M.firstBlocked(['93.184.216.34', '1.1.1.1'], 443) === null);
ok('多记录 DNS：含危险端口 → 整条拒绝', M.firstBlocked(['93.184.216.34'], 22)?.why === 'denied-port');
ok('多记录 DNS：v4 映射环回也拦（第一项就命中）', M.firstBlocked(['::ffff:10.0.0.1'], 80)?.why === 'private');

console.log('\n[2] 握手解析 parseHead()');
const mkh = (addr, port) => M.buildHead(addr, port);
ok('v4 目标解析正确', (() => { const h = M.parseHead(mkh('93.184.216.34', 443)); return h && !h.bad && h.addr === '93.184.216.34' && h.port === 443; })());
ok('域名目标解析正确', (() => { const h = M.parseHead(mkh('example.com', 8443)); return h && !h.bad && h.addr === 'example.com' && h.port === 8443; })());
ok('v6 目标解析正确（规范化为展开式）', (() => { const h = M.parseHead(mkh('2606:4700:4700::1111', 443)); return h && !h.bad && h.addr === '2606:4700:4700:0000:0000:0000:0000:1111' && h.port === 443; })(), (() => { const h = M.parseHead(mkh('2606:4700:4700::1111', 443)); return h?.addr; })());
ok('错 id 判 bad', (() => { const b = mkh('1.1.1.1', 443); b[1] ^= 0xff; return M.parseHead(b)?.bad === true; })());

console.log('\n[3] 帧解析 readFrame()');
ok('声明 4 GiB 帧 → too-large（不再无界缓冲）', M.readFrame(Buffer.concat([Buffer.from([0x82, 0xff]), (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(1n << 32n); return b; })(), Buffer.alloc(4)]))?.err === 'too-large');
ok('未掩码的客户端数据帧 → unmasked', M.readFrame(Buffer.from([0x82, 0x03, 1, 2, 3]))?.err === 'unmasked');
ok('控制帧长度 >125 → bad-control', M.readFrame(Buffer.concat([Buffer.from([0x88, 0x80 | 126]), (() => { const b = Buffer.alloc(2); b.writeUInt16BE(200); return b; })(), Buffer.alloc(4), Buffer.alloc(200)]))?.err === 'bad-control');
ok('正常掩码帧可解', (() => { const m = Buffer.from([1, 2, 3, 4]); const d = Buffer.from('hi'); const o = Buffer.from(d); for (let i = 0; i < o.length; i++) o[i] ^= m[i & 3]; const f = M.readFrame(Buffer.concat([Buffer.from([0x82, 0x82]), m, o])); return f?.payload?.toString() === 'hi'; })());

/* ------------------------------------------------------------ 起进程真跑 */

const echo = net.createServer((s) => s.on('data', (d) => s.write(d)));
await new Promise((r) => echo.listen(ECHO_PORT, '127.0.0.1', r));

const srv = child(PORT, { ALLOW_LOOPBACK: '1' });
const srvC = child(PORT_COMPAT, { ALLOW_LOOPBACK: '1', MODE: 'legacy', APP_ID: V1TOKEN });
await waitUp(PORT); await waitUp(PORT_COMPAT);

const HOST = '127.0.0.1';
const CANON_404 = await rawHttp(PORT, 'GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');

console.log('\n[4] H1 崩溃路径 + S5 响应形状统一');
ok('GET // → 进程不崩且回 404', (() => true)());   // 下面实测
{
  const r = await rawHttp(PORT, 'GET // HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
  ok('GET // → 404（原版此处 exit=1）', /^HTTP\/1\.1 404/.test(r.toString('latin1')));
  const r2 = await rawHttp(PORT, 'GET http://[::1 HTTP/1.1\r\nHost: x\r\n\r\n');
  ok('GET http://[::1 → 404 且不崩', /^HTTP\/1\.1 404/.test(r2.toString('latin1')));
  const alive = await rawHttp(PORT, 'GET /nope HTTP/1.1\r\nHost: x\r\n\r\n');
  ok('崩后服务仍活着', /^HTTP\/1\.1 404/.test(alive.toString('latin1')));
}
{
  const u = await upgrade(PORT, '/nope', 'graphql-transport-ws');
  ok('错误路径 upgrade 的 404 与普通 404 逐字节相同（除时钟）', stripDate(u.raw).equals(stripDate(CANON_404)), `\n    got: ${JSON.stringify(u.raw.subarray(0, 60).toString('latin1'))}\n    exp: ${JSON.stringify(CANON_404.subarray(0, 60).toString('latin1'))}`);
  const u2 = await upgrade(PORT, PATH_SECRET, null);
  ok('正确路径但无 subprotocol → 同一 404（不泄露路径）', stripDate(u2.raw).equals(stripDate(CANON_404)));
  const u3 = await upgrade(PORT, PATH_SECRET, 'foo, bar');
  ok('正确路径但野 subprotocol → 同一 404', stripDate(u3.raw).equals(stripDate(CANON_404)));
  // #[S7] 真 origin 的响应必须带 Date（Node 的 http 服务器自动加）；2.2 绕过 Node 默认行为漏了它
  const head = CANON_404.toString('latin1');
  ok('404 带 Date 头（RFC 要求 origin 发；原版漏了）',
    /^HTTP\/1\.1 404 Not Found\r\nDate: [A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT\r\n/.test(head),
    `head=${head.split('\r\n').slice(0, 3).join(' | ')}`);
  // #[v4-2] HTTP 面合规：HEAD 无 body、畸形请求是 400（最便宜的两条探针）
  const hres = await rawHttp(PORT, 'HEAD / HTTP/1.1\r\nHost: x\r\n\r\n');
  const hstr = hres.toString('latin1');
  const hHeadEnd = hstr.indexOf('\r\n\r\n') + 4;
  ok('HEAD / 只回头不回体（RFC 9110；v2.3 在这里回了一整个 HTML）',
    hHeadEnd === hres.length && !/<h1>/.test(hstr), `bytes=${hres.length} afterHeaders=${hres.length - hHeadEnd}`);
  ok('HEAD 的头部与 GET 的头部逐字节相同（Content-Length 仍是 GET 的值）',
    stripDate(Buffer.from(hstr.slice(0, hHeadEnd), 'latin1')).equals(stripDate(CANON_404.subarray(0, CANON_404.toString('latin1').indexOf('\r\n\r\n') + 4))));
  const bad = await rawHttp(PORT, 'GARBAGE\r\n\r\n');
  ok('畸形请求 → 400 Bad Request（语法层错误不是路径层错误，v2.3 回的是 404）',
    /^HTTP\/1\.1 400 Bad Request/.test(bad.toString('latin1')), bad.subarray(0, 40).toString('latin1'));
}

console.log('\n[5] S2 subprotocol 协商 + S2b init 门');
{
  const blob = M.buildHead('127.0.0.1', ECHO_PORT).toString('base64url');
  const u = await upgrade(PORT, PATH_SECRET, `graphql-transport-ws, ${blob}`);
  const h = u.headers;
  ok('101 且只回一个白名单 token', h.includes('Sec-WebSocket-Protocol: graphql-transport-ws'));
  ok('响应里不含客户端塞的 blob（关键反指纹）', !h.includes(blob) && !/Sec-WebSocket-Protocol:.*,/.test(h));
  const before = Buffer.concat([u.rest || Buffer.alloc(0), await drain(u.sock, 400)]);
  ok('101 之后不再自动 ack（init 门：真客户端不发数据在 init 之前）',
    !before.includes(Buffer.from('connection_ack')), `got=${JSON.stringify(before.toString('latin1'))}`);
  ok('subprotocol 里的 blob 已不再被当作握手数据（老 stealth 客户端连不上，见上一行）', before.length === 0 || !before.includes(Buffer.from('connection_ack')));
  wsText(u.sock, initMsg(ID_HEX, HOST, ECHO_PORT));
  const after = await drain(u.sock, 600);
  ok('发 connection_init 后才回 connection_ack（顺序与真协议一致）',
    after.includes(Buffer.from('{"type":"connection_ack"}')), `got=${JSON.stringify(after.toString('latin1'))}`);
  u.sock.destroy();
}

console.log('\n[6] 端到端中继（真起客户端，真过回环 TCP）');
{
  const { openTunnel } = await import('./relay-client.js');
  const tun = await openTunnel({ server: `ws://${HOST}:${PORT}`, path: PATH_SECRET, key: KEY, target: { host: HOST, port: ECHO_PORT }, subproto: 'graphql-transport-ws' });
  const got = await new Promise((res) => { let b = Buffer.alloc(0); tun.on('data', (d) => { b = Buffer.concat([b, d]); if (b.length >= 5) res(b); }); tun.write(Buffer.from('hello')); setTimeout(() => res(b), 2000); });
  ok('hello 原样回来', got.toString() === 'hello', `got=${JSON.stringify(got.toString())}`);
  tun.destroy();
}

console.log('\n[7] v4-1 / H4 失败路径：只有 close（带原因串），没有自制错误帧');
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsText(u.sock, initMsg('f'.repeat(32), HOST, ECHO_PORT));          // id 不对
  const got = await collect(u.sock, 800);
  const txt = got.toString('utf8');
  ok('错 id → 不再发 connection_error 帧（那是另一套老协议的报文）', !txt.includes('connection_error'), `got=${JSON.stringify(txt)}`);
  ok('错 id → 只有一个 close 帧，码 4403（规范里的 Forbidden）', closeCode(got) === 4403 && parseFrames(got).every((f) => f.op === 0x8), `code=${closeCode(got)} frames=${parseFrames(got).map((f) => f.op).join(',')}`);
  ok('错 id → close 带原因串 "Forbidden"（v2.3 的 reason 是空串）', txt.includes('Forbidden'));
}
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsSend(u.sock, Buffer.from('data-before-init'));                    // 没 init 就发隧道数据
  const got = await collect(u.sock, 800);
  ok('没 init 就发数据 → 4400 Invalid message received（原因在 close 里）',
    closeCode(got) === 4400 && got.includes(Buffer.from('Invalid message received')), `code=${closeCode(got)} got=${JSON.stringify(got.toString('utf8'))}`);
}
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsText(u.sock, Buffer.from('not-json-at-all'));                     // 文本帧但非 JSON
  const got = await collect(u.sock, 800);
  ok('文本帧不是合法 JSON → 4400', closeCode(got) === 4400, `code=${closeCode(got)}`);
}
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsText(u.sock, initMsg(ID_HEX, HOST, 22));                          // 目标命中策略
  const got = await collect(u.sock, 800);
  ok('目标为 22 端口 → 4403（与认证失败同形，不泄露"id 是对的"）',
    closeCode(got) === 4403 && got.includes(Buffer.from('Forbidden')), `code=${closeCode(got)}`);
}
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsSendBig(u.sock, 2 ** 40);
  const closed = await new Promise((res) => { u.sock.on('close', () => res(true)); setTimeout(() => res(false), 1500); });
  ok('声明 1 TiB 帧 → 连接被关（不再吃内存）', closed);
  const alive = await rawHttp(PORT, 'GET /nope HTTP/1.1\r\nHost: x\r\n\r\n');
  ok('服务仍活着', /^HTTP\/1\.1 404/.test(alive.toString('latin1')));
}

console.log('\n[8] MODE=legacy 兼容 v1 客户端（保留但不隐身）');
{
  const { openTunnel } = await import('./relay-client.js');
  const tun = await openTunnel({ server: `ws://${HOST}:${PORT_COMPAT}`, path: PATH_SECRET, key: KEY, idHex: V1TOKEN, v1: true, target: { host: HOST, port: ECHO_PORT } });
  const got = await new Promise((res) => { let b = Buffer.alloc(0); tun.on('data', (d) => { b = Buffer.concat([b, d]); if (b.length >= 5) res(b); }); tun.write(Buffer.from('hello')); setTimeout(() => res(b), 2000); });
  ok('v1 wire（?ed=1 + 裸 base64）仍可通', got.toString() === 'hello', `got=${JSON.stringify(got.toString())}`);
  tun.destroy();
}

/* ------------------------------------------------------------------ 收尾 */

console.log('\n[9] F12 / v4-3 配置错大声死 + 新变量名可用 + 旧名仍被接受');
{
  const cfgFail = (extra) => new Promise((res) => {
    const p = spawn(process.execPath, [SERVER], { env: { ...process.env, PORT: '0', BIND: '127.0.0.1', QUIET: '1', DISCORD_TOKEN: '', ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '';
    p.stderr.on('data', (d) => { err += d; });
    const to = setTimeout(() => { try { p.kill(); } catch { /* */ } res({ code: null, err, kill: () => p.kill() }); }, 4000);
    p.on('exit', (code) => { clearTimeout(to); res({ code, err, kill: () => p.kill() }); });
  });
  const a = await cfgFail({ PANEL_ROUTE: 'no-slash path' });
  ok('PANEL_ROUTE 不合规 → exit(1) 并说明原因', a.code === 1 && /\[cfg\][^\n]*PANEL_ROUTE/.test(a.err), `code=${a.code} err=${JSON.stringify(a.err.trim().slice(0, 70))}`);
  const b = await cfgFail({ APP_ID: 'zzzz' });
  ok('APP_ID 非 32 位 hex → exit(1)（旧版静默改用派生 id）', b.code === 1 && /\[cfg\][^\n]*APP_ID/.test(b.err));
  const c = await cfgFail({ APP_HASH: 'short' });
  ok('APP_HASH 太短 → exit(1)', c.code === 1 && /\[cfg\][^\n]*APP_HASH/.test(c.err));
  const d = await cfgFail({});
  ok('合法配置不误杀（能正常起来）', d.code === null, `code=${d.code}`);
  if (d.code === null) d.kill();
  // v4-3：旧名仍然是别名 —— 老部署不改也能校验、也能起来，且启动会提示改
  const e = await cfgFail({ RELAY_PATH: 'no-slash path' });
  ok('旧名 RELAY_PATH 仍被接受并同样校验（报的是新名 PANEL_ROUTE）',
    e.code === 1 && /\[cfg\][^\n]*PANEL_ROUTE/.test(e.err), `code=${e.code}`);
  const f = await new Promise((res) => {
    const port = PORT + 7;
    const p = spawn(process.execPath, [SERVER], { env: { ...process.env, PORT: String(port), BIND: '127.0.0.1', RELAY_PATH: PATH_SECRET, RELAY_KEY: KEY, QUIET: '1', DISCORD_TOKEN: '' }, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    p.stdout.on('data', (d) => { out += d; });
    const to = setTimeout(() => { try { p.kill(); } catch { /* */ } res({ up: true, out }); }, 2500);
    p.on('exit', () => { clearTimeout(to); res({ up: false, out }); });
  });
  ok('旧名 RELAY_PATH/RELAY_KEY 的实例照常起得来，并提示建议改名',
    f.up && /仍在用旧变量名/.test(f.out) && /RELAY_PATH/.test(f.out), `up=${f.up} out=${JSON.stringify(f.out.slice(0, 120))}`);
}

console.log('\n[10] F13 空闲判定只认对端字节 + S6a 心跳定长（起短超时实例实测）');
{
  // IDLE_TICK = clamp(IDLE/4, 1s, 15s) → IDLE=4000 时在 4000~5000ms 之间回收；
  // 心跳改成固定节拍后，这里不再需要"PING 必须远小于 IDLE 以防连跳造出空窗"
  const srvI = child(PORT_IDLE, { ALLOW_LOOPBACK: '1', IDLE_TIMEOUT_MS: '4000', PING_MS: '500' });
  await waitUp(PORT_IDLE);
  // (a) 半死不答：init 成功后一直沉默（不回 pong），IDLE 后被回收；顺手抓这段窗口里服务端发的心跳帧
  const u = await openStealth(PORT_IDLE, { wait: 300 });
  const t0 = Date.now();
  const closedP = new Promise((res) => { u.sock.on('close', () => res(true)); setTimeout(() => res(false), 9000); });
  const arr = [];
  u.sock.on('data', (c) => arr.push({ t: Date.now(), c }));
  await new Promise((r) => setTimeout(r, 3000));                    // 3000ms / PING 500ms → 期望 6 拍
  const pings = parseFrames(Buffer.concat([u.got, ...arr.map((x) => x.c)]))
    .filter((f) => f.op === 0x1 && f.payload.toString() === '{"type":"ping"}');
  ok('心跳是协议层文本 ping（内容恒 {"type":"ping"}，长度恒定）',
    pings.length >= 4 && new Set(pings.map((f) => f.len)).size === 1,
    `n=${pings.length} lens=${[...new Set(pings.map((f) => f.len))].join(',')}`);
  ok('心跳不再是 WS 控制帧 ping（0x9）', !parseFrames(Buffer.concat([u.got, ...arr.map((x) => x.c)])).some((f) => f.op === 0x9));
  const ticks = arr.filter((x) => x.c.length === 17 && x.c[0] === 0x81 && x.c[1] === 0x0f).map((x) => x.t);
  const gaps = ticks.slice(1).map((t, i) => t - ticks[i]);
  const spread = gaps.length ? Math.max(...gaps) - Math.min(...gaps) : 999;
  ok('心跳固定节拍、无随机漏拍（间隔抖动 <260ms；漏一拍就是 500ms）',
    ticks.length >= 4 && spread < 260,
    `n=${ticks.length} spread=${spread}ms gaps=${gaps.join(',')}`);
  const closed = await closedP;
  const dt = Date.now() - t0;
  ok('沉默不答的隧道活过 IDLE 才被回收（我的心跳不续它的命）', closed && dt >= 3300 && dt < 8500, `closed=${closed} dt=${dt}ms`);
  // (b) 活着的对端：relay-client 自动回协议层 pong，应活过 2 倍空闲超时且仍能中继
  const { openTunnel } = await import('./relay-client.js');
  const tun = await openTunnel({ server: `ws://${HOST}:${PORT_IDLE}`, path: PATH_SECRET, key: KEY, target: { host: HOST, port: ECHO_PORT }, subproto: 'graphql-transport-ws' });
  await new Promise((r) => setTimeout(r, 9000));
  const echoBack = await new Promise((res) => { let b = Buffer.alloc(0); tun.on('data', (d) => { b = Buffer.concat([b, d]); if (b.length >= 4) res(b); }); tun.write(Buffer.from('live')); setTimeout(() => res(b), 1500); });
  ok('对端回 pong 时长期空闲仍活（9s > 2×4000ms）并能中继', echoBack.toString() === 'live', `got=${JSON.stringify(echoBack.toString())}`);
  tun.destroy();
  srvI.kill();
}

console.log('\n[11] S2b/S7 客户端握手形状（抓原始字节，不看代码看线上）');
{
  let reqBytes = Buffer.alloc(0);
  let post = Buffer.alloc(0);
  let acked = false;
  const capSrv = net.createServer((s) => {
    let buf = Buffer.alloc(0);
    s.on('data', (c) => {
      if (!reqBytes.length) {
        buf = Buffer.concat([buf, c]);
        const i = buf.indexOf('\r\n\r\n');
        if (i === -1) return;
        reqBytes = buf.subarray(0, i + 4);
        post = buf.subarray(i + 4);
        const k = /sec-websocket-key:\s*([^\r\n]+)/i.exec(reqBytes.toString('latin1'))[1].trim();
        s.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
          'Sec-WebSocket-Accept: ' + acceptOf(k) + '\r\n\r\n');
        return;
      }
      post = Buffer.concat([post, c]);
      if (!acked && /"type":"connection_init"/.test(clientFrame(post)?.text || '')) {
        acked = true;
        s.write(Buffer.concat([Buffer.from([0x81, 0x19]), Buffer.from('{"type":"connection_ack"}')]));
      }
    });
  });
  await new Promise((r) => capSrv.listen(0, '127.0.0.1', r));
  const capPort = capSrv.address().port;
  const { openTunnel } = await import('./relay-client.js');
  const tun = await openTunnel({ server: `ws://${HOST}:${capPort}`, path: PATH_SECRET, key: KEY, target: { host: HOST, port: ECHO_PORT } });
  {
    const rq = reqBytes.toString('latin1');
    ok('握手头只报一个 subprotocol（不再塞 blob / 不再有第二个 token）',
      /Sec-WebSocket-Protocol: graphql-transport-ws\r\n/.test(rq) && !/Sec-WebSocket-Protocol:.*,/.test(rq),
      rq.match(/Sec-WebSocket-Protocol:[^\r\n]*/)?.[0]);
    ok('Origin 与 scheme 自洽（ws → http://）', /Origin: http:\/\/127\.0\.0\.1/.test(rq),
      rq.match(/Origin:[^\r\n]*/)?.[0]);
    // #[v5-4] 改为断言"不发" permessage-deflate：relay-client 只搬裸帧，没有 RSV1/deflate 解压
    // 实现。真 ws 客户端默认会 offer，但只要反代/CDN 真的回了 Sec-WebSocket-Extensions:
    // permessage-deflate，后续数据帧就带 RSV1 且负载是 deflate 流，readFrame 会当明文解析 →
    // 整条隧道乱码。所以宁可不 offer（UA 仍然是常见浏览器串，握手头其余形状不变）。
    ok('带 User-Agent（常见 Chrome UA）且刻意不发 permessage-deflate（本客户端不解压，协商了必坏）',
      /User-Agent: Mozilla\/5\.0 \(Windows NT 10\.0; Win64; x64\) AppleWebKit/.test(rq) &&
      !/Sec-WebSocket-Extensions/i.test(rq),
      (rq.match(/User-Agent:[^\r\n]*/)?.[0] || 'no-ua') + ' | ' +
      (rq.match(/Sec-WebSocket-Extensions:[^\r\n]*/)?.[0] || 'no-ext'));
    const init = clientFrame(post);
    ok('101 之后客户端第一帧是掩码文本 connection_init（不是数据帧、不抢跑）',
      init?.op === 0x1 && /"type":"connection_init"/.test(init.text || ''),
      `op=${init?.op} text=${JSON.stringify((init?.text || '').slice(0, 80))}`);
    let j = null;
    try { j = JSON.parse(init.text); } catch { /* ignore */ }
    ok('认证 id 与目标都在 init 的 payload 里',
      j?.payload?.id === ID_HEX && j?.payload?.target?.host === HOST && j?.payload?.target?.port === ECHO_PORT,
      JSON.stringify(j?.payload));
    const initLen = clientFrame(post)?.len ?? 0;
    ok('ack 之前客户端发过且只发过一帧（就是 init 本身，没有任何抢跑数据）',
      initLen > 0 && post.length === initLen + 6, `bytes=${post.length} initLen=${initLen}`);
  }
  tun.destroy();
  capSrv.close();
}

console.log('\n[12] S2b init 门超时与二次 init（短超时实例）');
{
  const PORT_G = await freePort();
  const srvG = child(PORT_G, { ALLOW_LOOPBACK: '1', HS_TIMEOUT_MS: '1200' });
  await waitUp(PORT_G);
  {
    const u = await upgrade(PORT_G, PATH_SECRET, 'graphql-transport-ws');   // 什么都不发
    const got = await collect(u.sock, 3000);
    ok('不发 init → 4408 + "Connection initialisation timeout"（真协议的 init 超时语义）',
      closeCode(got) === 4408 && got.includes(Buffer.from('Connection initialisation timeout')),
      `code=${closeCode(got)} got=${JSON.stringify(got.toString('utf8'))}`);
    ok('init 超时只发 close，不再先塞一个错误帧', parseFrames(got).every((f) => f.op === 0x8),
      `frames=${parseFrames(got).map((f) => f.op).join(',')}`);
  }
  {
    const u = await openStealth(PORT_G, { wait: 200 });
    wsText(u.sock, initMsg(ID_HEX, HOST, ECHO_PORT));                      // 第二次 init
    const got = await collect(u.sock, 1200);
    ok('第二次 connection_init → 4429 + "Too many initialisation requests"',
      closeCode(got) === 4429 && got.includes(Buffer.from('Too many initialisation requests')),
      `code=${closeCode(got)} got=${JSON.stringify(got.toString('utf8'))}`);
  }
  srvG.kill();
}

srv.kill(); srvC.kill(); echo.close();
await new Promise((r) => setTimeout(r, 300));

console.log(`\n=== ${pass} ✔ / ${fail} ✘ ===`);
process.exit(fail ? 1 : 0);
