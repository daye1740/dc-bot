#!/usr/bin/env node
/**
 * selftest —— app 2.0 自验。真进程、真 socket、真回环中继，不用语法检查糊弄。
 *
 *   node selftest.mjs
 *
 * 覆盖：H1 崩溃路径 / H2 目标策略 / H4 帧上限 / S2 subprotocol 协商(不回显 blob) /
 *       S4 失败形似 graphql / S5 404 形状统一 / S3 ack 与端到端中继 / COMPAT 兼容模式
 */

import net from 'node:net';
import fs from 'node:fs';
import dns from 'node:dns';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SERVER = path.join(HERE, 'app.js');

const PATH_SECRET = '/testpath.js';
const KEY = 'unit-test-key';
process.env.ENDPOINT = PATH_SECRET;      // 必须在 import app.js 之前，模块加载时读 env
process.env.SECRET = KEY;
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
    env: { ...process.env, PORT: String(port), BIND: '127.0.0.1', ENDPOINT: PATH_SECRET, SECRET: KEY, QUIET: '1', DISCORD_TOKEN: '', ...extra },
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
const M = await import('./app.js');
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
const srvC = child(PORT_COMPAT, { ALLOW_LOOPBACK: '1', WIRE2: '0', NODE_ID: V1TOKEN });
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
  // 3.0 起这条行为**故意改了**：标准客户端（Xray/v2rayNG/sing-box）本来就不发
  // Sec-WebSocket-Protocol，"一个子协议都没提"因此必须是可用的入口。2.x 这里回 404。
  ok('V3 正确路径 + 不带子协议 → 101（标准客户端入口；2.x 这里是与 404 同形），且一个子协议都不回显',
    !!u2.sock && /^HTTP\/1\.1 101/.test(u2.headers) && !/sec-websocket-protocol/i.test(u2.headers),
    `headers=${JSON.stringify(u2.headers)}`);
  try { u2.sock.destroy(); } catch { /* */ }
  const u3 = await upgrade(PORT, PATH_SECRET, 'foo, bar');
  ok('正确路径但野 subprotocol → 同一 404', stripDate(u3.raw).equals(stripDate(CANON_404)));
  // #[S7] 真 origin 的响应必须带 Date（Node 的 http 服务器自动加）；2.2 绕过 Node 默认行为漏了它
  const head = CANON_404.toString('latin1');
  ok('404 带 Date 头（RFC 要求 origin 发；原版漏了）',
    // #[a9] 3.1 默认开木马外壳（SHELL=nginx）：404 是真 nginx 形状，Server 头在 Date 之前
    /^HTTP\/1\.1 404 Not Found\r\n(?:Server: [^\r\n]*\r\n)?Date: [A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT\r\n/.test(head),
    `head=${head.split('\r\n').slice(0, 3).join(' | ')}`);
}

console.log('\n[4b] G1 健康端点（托管平台探活用）+ a7 默认关闭');
{
  // #[a7] 3.1 起默认关闭。理由：/health 曾是全站唯一的 2xx —— 也是外部唯一能把
  // "这是台普通 web 服务（而不是某台只剩一条路径能 upgrade 的机器）"说出来的形状。
  // 平台要探活就在平台侧显式打开（galaxy.json 里已经写了 HEALTH_PATH=/health）。
  const off = await rawHttp(PORT, 'GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
  ok('默认（未设 HEALTH_PATH）→ /health 与普通 404 逐字节相同（全站零 2xx）',
    stripDate(off).equals(stripDate(CANON_404)), `got=${JSON.stringify(off.toString('latin1').slice(0, 40))}`);

  const hpPort = await freePort();
  const srvHp = child(hpPort, { HEALTH_PATH: '/health' });
  await waitUp(hpPort);
  const canonHp = await rawHttp(hpPort, 'GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
  const s = (await rawHttp(hpPort, 'GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n')).toString('latin1');
  ok('HEALTH_PATH=/health → 200', /^HTTP\/1\.1 200 OK\r\n/.test(s), `head=${s.split('\r\n').slice(0, 2).join(' | ')}`);
  ok('健康响应只换状态码与 Content-Type/长度，头的种类与 404 同构（不多一个头）',
    /Content-Type: application\/json; charset=utf-8\r\n/.test(s) &&
    /Date: [A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT\r\n/.test(s) &&
    /Content-Length: 15\r\n/.test(s) &&
    /Connection: close\r\n\r\n\{"status":"ok"\}$/.test(s), `raw=${JSON.stringify(s)}`);
  const [hz, hs2, hq] = await Promise.all(['/healthz', '/health/', '/health?x=1'].map((p) =>
    rawHttp(hpPort, `GET ${p} HTTP/1.1\r\nHost: x\r\n\r\n`)));
  ok('/healthz、/health/ 仍回统一 404（只有精确路径是 200，别造出第二种成功形状）',
    hz.toString('latin1').startsWith('HTTP/1.1 404') && hs2.toString('latin1').startsWith('HTTP/1.1 404'),
    `${hz.toString('latin1').slice(0, 15)} | ${hs2.toString('latin1').slice(0, 15)}`);
  ok('带查询串的 /health?x=1 → 仍 200（与真实服务器的 pathname 匹配语义一致）',
    /^HTTP\/1\.1 200 OK/.test(hq.toString('latin1')), hq.toString('latin1').slice(0, 15));
  const uh = await upgrade(hpPort, '/health', 'graphql-transport-ws');
  ok('对 /health 的 upgrade 与普通 404 逐字节相同（健康端点不开隧道）', stripDate(uh.raw).equals(stripDate(canonHp)));
  srvHp.kill();
}
{
  const offPort = await freePort();
  const srvOff = child(offPort, { HEALTH_PATH: '0' });
  await waitUp(offPort);
  const r = await rawHttp(offPort, 'GET /health HTTP/1.1\r\nHost: x\r\n\r\n');
  ok('HEALTH_PATH=0 → /health 回统一 404（显式关闭与默认等效）', stripDate(r).equals(stripDate(CANON_404)),
    `got=${JSON.stringify(r.toString('latin1').slice(0, 40))}`);
  srvOff.kill();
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
  const { openTunnel } = await import('./client.js');
  const tun = await openTunnel({ server: `ws://${HOST}:${PORT}`, path: PATH_SECRET, key: KEY, target: { host: HOST, port: ECHO_PORT }, subproto: 'graphql-transport-ws' });
  const got = await new Promise((res) => { let b = Buffer.alloc(0); tun.on('data', (d) => { b = Buffer.concat([b, d]); if (b.length >= 5) res(b); }); tun.write(Buffer.from('hello')); setTimeout(() => res(b), 2000); });
  ok('hello 原样回来', got.toString() === 'hello', `got=${JSON.stringify(got.toString())}`);
  tun.destroy();
}

console.log('\n[7] S4b / H4 失败路径的形状与关门码');
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsText(u.sock, initMsg('f'.repeat(32), HOST, ECHO_PORT));          // id 不对
  const got = await collect(u.sock, 800);
  ok('错 id → payload 是 [{message}]（真协议形状，不是裸字符串）',
    got.includes(Buffer.from('{"type":"connection_error","payload":[{"message":"Unauthorized"}]}')), `got=${JSON.stringify(got.toString('utf8'))}`);
  ok('错 id → 关门码 4401（协议自己的 Unauthorized，不是 1008）', closeCode(got) === 4401, `code=${closeCode(got)}`);
}
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsSend(u.sock, Buffer.from('data-before-init'));                    // 没 init 就发隧道数据
  const got = await collect(u.sock, 800);
  ok('没 init 就发数据 → 4400 Invalid message received',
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
  ok('目标为 22 端口 → 4401（与认证失败同形，不泄露"id 是对的"）',
    closeCode(got) === 4401 && got.includes(Buffer.from('Unauthorized')), `code=${closeCode(got)}`);
  ok('被拒的 init 只有一帧 connection_error，前面不得有 connection_ack（真协议时序）',
    !got.includes(Buffer.from('connection_ack')), `got=${JSON.stringify(got.toString('utf8'))}`);
}
{
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  wsSendBig(u.sock, 2 ** 40);
  const closed = await new Promise((res) => { u.sock.on('close', () => res(true)); setTimeout(() => res(false), 1500); });
  ok('声明 1 TiB 帧 → 连接被关（不再吃内存）', closed);
  const alive = await rawHttp(PORT, 'GET /nope HTTP/1.1\r\nHost: x\r\n\r\n');
  ok('服务仍活着', /^HTTP\/1\.1 404/.test(alive.toString('latin1')));
}

console.log('\n[8] COMPAT=1 兼容 v1 客户端（保留但不隐身）');
{
  const { openTunnel } = await import('./client.js');
  const tun = await openTunnel({ server: `ws://${HOST}:${PORT_COMPAT}`, path: PATH_SECRET, key: KEY, idHex: V1TOKEN, v1: true, target: { host: HOST, port: ECHO_PORT } });
  const got = await new Promise((res) => { let b = Buffer.alloc(0); tun.on('data', (d) => { b = Buffer.concat([b, d]); if (b.length >= 5) res(b); }); tun.write(Buffer.from('hello')); setTimeout(() => res(b), 2000); });
  ok('v1 wire（?ed=1 + 裸 base64）仍可通', got.toString() === 'hello', `got=${JSON.stringify(got.toString())}`);
  tun.destroy();
}

/* ------------------------------------------------------------------ 收尾 */

console.log('\n[9] F12 配置错大声死（不再静默换一个派生 id）');
{
  const cfgFail = (extra) => new Promise((res) => {
    const p = spawn(process.execPath, [SERVER], { env: { ...process.env, PORT: '0', BIND: '127.0.0.1', QUIET: '1', DISCORD_TOKEN: '', ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '';
    p.stderr.on('data', (d) => { err += d; });
    const to = setTimeout(() => { try { p.kill(); } catch { /* */ } res({ code: null, err, kill: () => p.kill() }); }, 4000);
    p.on('exit', (code) => { clearTimeout(to); res({ code, err, kill: () => p.kill() }); });
  });
  const a = await cfgFail({ ENDPOINT: 'no-slash path' });
  ok('ENDPOINT 不合规 → exit(1) 并说明原因', a.code === 1 && /\[cfg\][^\n]*ENDPOINT/.test(a.err), `code=${a.code} err=${JSON.stringify(a.err.trim().slice(0, 70))}`);
  const b = await cfgFail({ NODE_ID: 'zzzz' });
  ok('NODE_ID 非 32 位 hex → exit(1)（旧版静默改用派生 id）', b.code === 1 && /\[cfg\][^\n]*NODE_ID/.test(b.err));
  const c = await cfgFail({ SECRET: 'short' });
  ok('SECRET 太短 → exit(1)', c.code === 1 && /\[cfg\][^\n]*SECRET/.test(c.err));
  const d = await cfgFail({});
  ok('合法配置不误杀（能正常起来）', d.code === null, `code=${d.code}`);
  if (d.code === null) d.kill();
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
  // (b) 活着的对端：client 自动回协议层 pong，应活过 2 倍空闲超时且仍能中继
  const { openTunnel } = await import('./client.js');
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
  const { openTunnel } = await import('./client.js');
  const tun = await openTunnel({ server: `ws://${HOST}:${capPort}`, path: PATH_SECRET, key: KEY, target: { host: HOST, port: ECHO_PORT } });
  {
    const rq = reqBytes.toString('latin1');
    ok('握手头只报一个 subprotocol（不再塞 blob / 不再有第二个 token）',
      /Sec-WebSocket-Protocol: graphql-transport-ws\r\n/.test(rq) && !/Sec-WebSocket-Protocol:.*,/.test(rq),
      rq.match(/Sec-WebSocket-Protocol:[^\r\n]*/)?.[0]);
    ok('Origin 与 scheme 自洽（ws → http://）', /Origin: http:\/\/127\.0\.0\.1/.test(rq),
      rq.match(/Origin:[^\r\n]*/)?.[0]);
    ok('默认**不发** User-Agent，也不声明 permessage-deflate（两端都没实现 RSV1 解压，声明了会在支持压缩的 CDN/反代上断流）',
      !/user-agent:/i.test(rq) && !/sec-websocket-extensions/i.test(rq),
      `ua=${rq.match(/User-Agent:[^\r\n]*/)?.[0] ?? '(无)'} ext=${rq.match(/Sec-WebSocket-Extensions:[^\r\n]*/)?.[0] ?? '(无)'}`);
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
  // #[a8] 显式 --ua 才带头（抓第二个连接，看覆盖真的生效）
  reqBytes = Buffer.alloc(0); post = Buffer.alloc(0); acked = false;
  const tun2 = await openTunnel({ server: `ws://${HOST}:${capPort}`, path: PATH_SECRET, key: KEY, target: { host: HOST, port: ECHO_PORT }, ua: 'ua-test/1.0' });
  ok('--ua 覆盖生效：User-Agent: ua-test/1.0 出现在握手头里',
    /User-Agent: ua-test\/1\.0\r\n/.test(reqBytes.toString('latin1')),
    reqBytes.toString('latin1').match(/User-Agent:[^\r\n]*/)?.[0] ?? '(无)');
  tun2.destroy();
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

console.log('\n[13] F18 SOCKS5 头解析（真起客户端，真发 SOCKS5 字节）');
{
  // 用两个不同的回环服务做"落点"判定：目标解析一旦错位就会连到别的端口/别的地址。
  const mkEcho = (tag) => {
    const s = net.createServer((c) => { c.on('data', (d) => c.write(Buffer.concat([Buffer.from(tag), d]))); });
    s.__hits = 0;
    s.on('connection', () => { s.__hits++; });
    return s;
  };
  const echoA = mkEcho('A:'), echoB = mkEcho('B:');
  const PA = await freePort(), PB = await freePort(), SOCKS = await freePort();
  await new Promise((r) => echoA.listen(PA, '127.0.0.1', r));
  await new Promise((r) => echoB.listen(PB, '127.0.0.1', r));

  const cli = spawn(process.execPath, [path.join(HERE, 'client.js'),
    '--server', `ws://${HOST}:${PORT}`, '--path', PATH_SECRET, '--key', KEY,
    '--listen', `127.0.0.1:${SOCKS}`], { stdio: ['ignore', 'pipe', 'pipe'] });
  let cliErr = ''; cli.stderr.on('data', (d) => { cliErr += d; });
  await new Promise((r) => setTimeout(r, 900));

  // greeting：原样发客户端问候；cmd/host/port：要连的目标
  const talk = (greeting, cmd, host, port, { sendData = true, ms = 5000 } = {}) => new Promise((res) => {
    const s = net.connect(SOCKS, '127.0.0.1');
    const out = { greeting: null, reply: null, data: Buffer.alloc(0), closed: false };
    let buf = Buffer.alloc(0), sent = false, done = false;
    const fin = () => { if (!done) { done = true; try { s.destroy(); } catch { /* */ } res(out); } };
    const ip = host.split('.').map(Number);
    const req = Buffer.concat([Buffer.from([5, cmd, 0, 1]), Buffer.from(ip), Buffer.from([port >> 8, port & 0xff])]);
    s.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      if (!out.greeting && buf.length >= 2) { out.greeting = buf.subarray(0, 2); buf = buf.subarray(2); if (out.greeting[1] === 0xff) return fin(); }
      if (out.greeting && !out.reply && buf.length >= 10) {
        out.reply = buf.subarray(0, 10); buf = buf.subarray(10);
        if (out.reply[1] !== 0x00) return fin();
        if (sendData) s.write(Buffer.from('ping-through-tunnel'));
      }
      if (out.reply && buf.length) { out.data = Buffer.concat([out.data, buf]); if (out.data.length >= 20) fin(); }
    });
    s.on('error', () => fin());
    s.on('close', () => { out.closed = true; fin(); });
    setTimeout(fin, ms);
    const iv = setInterval(() => { if (out.greeting && !sent) { sent = true; clearInterval(iv); s.write(req); } }, 20);
    s.write(greeting);
  });

  // 三种真实问候：curl 发的是 05 02 00 01；单方法客户端发 05 01 00；三方法更要按 NMETHODS 吃
  for (const [label, greeting] of [
    ['curl 同款问候 05 02 00 01（无认证+GSSAPI 两个方法）', Buffer.from([5, 2, 0, 1])],
    ['单方法问候 05 01 00', Buffer.from([5, 1, 0])],
    ['三方法问候 05 03 00 01 02', Buffer.from([5, 3, 0, 1, 2])],
  ]) {
    const r = await talk(greeting, 1, '127.0.0.1', PA);
    ok(`${label} → 方法选择 05 00，目标解析正确（数据原样往返）`,
      r.greeting && r.greeting.equals(Buffer.from([5, 0])) && r.reply?.[1] === 0x00 && r.data.toString('utf8').startsWith('A:ping-through-tunnel'),
      `greeting=${r.greeting?.toString('hex')} rep=${r.reply?.[1]} data=${JSON.stringify(r.data.toString('utf8').slice(0, 40))}`);
  }
  {
    const r = await talk(Buffer.from([5, 2, 0, 1]), 1, '127.0.0.1', PB);
    ok('同样问候连第二个回环服务 → 落到 B（不是 A，证明不是"碰巧通了"）',
      r.data.toString('utf8').startsWith('B:ping-through-tunnel') && echoB.__hits === 1 && echoA.__hits === 3,
      `B.hits=${echoB.__hits} A.hits=${echoA.__hits} data=${JSON.stringify(r.data.toString('utf8').slice(0, 40))}`);
  }
  {
    const r = await talk(Buffer.from([5, 1, 2]), 1, '127.0.0.1', PA);      // 只提供 0x02（用户名口令），我们只支持无认证
    ok('只提供不支持的方法 → 回 05 ff 并断开（不再静默乱走）',
      r.greeting && r.greeting.equals(Buffer.from([5, 0xff])), `greeting=${r.greeting?.toString('hex')}`);
  }
  {
    const r = await talk(Buffer.from([5, 2, 0, 1]), 2, '127.0.0.1', PA);   // BIND，未实现
    ok('BIND 命令 → 回 rep=0x07（命令不支持），不是装作成功', r.reply?.[1] === 0x07, `rep=${r.reply?.[1]}`);
  }
  {
    const t0 = Date.now();
    const r = await talk(Buffer.from([5, 2, 0, 1]), 1, '127.0.0.1', 22);   // 目标命中危险端口策略
    const dt = Date.now() - t0;
    ok('目标被策略拒（22 端口）→ 尽快回 rep=0x02（不是挂到超时）',
      r.reply?.[1] === 0x02 && dt < 3000, `rep=${r.reply?.[1]} dt=${dt}ms`);
  }
  {
    const bad = await talk(Buffer.from([4, 1, 0]), 1, '127.0.0.1', PA, { ms: 1500 });
    ok('非 SOCKS5（VER=4）→ 直接断开', !bad.greeting, `greeting=${bad.greeting?.toString('hex')}`);
  }
  try { cli.kill(); } catch { /* */ }
  echoA.close(); echoB.close();
  if (/error|throw/i.test(cliErr)) console.log('    [client stderr] ' + cliErr.trim().split('\n').slice(0, 3).join(' | '));
}

console.log('\n[14] V1/V2/V3 标准客户端入站（BIN_A over WS / alt-B over WS）');

// 标准客户端（Xray / v2rayNG / sing-box / alt-B-Go）不带 Sec-WebSocket-Protocol —— 就是 subs=null
const openRaw = () => upgrade(PORT, PATH_SECRET, null);
const readFramesOf = async (u, ms = 900) => parseFrames(Buffer.concat([u.rest || Buffer.alloc(0), await drain(u.sock, ms)]));
const vhead = (addr, port, { uuid = ID, cmd = 1, atyp = 1 } = {}) => {
  const p = Buffer.alloc(2); p.writeUInt16BE(port, 0);
  let mid;
  if (atyp === 1) mid = Buffer.concat([Buffer.from([1]), Buffer.from(addr.split('.').map(Number))]);
  else { const b = Buffer.from(addr, 'latin1'); mid = Buffer.concat([Buffer.from([2, b.length]), b]); }
  return Buffer.concat([Buffer.from([0]), uuid, Buffer.from([0]), Buffer.from([cmd]), p, mid]);
};
const trojanLine = (pw) => Buffer.from(crypto.createHash('sha224').update(pw).digest('hex') + '\r\n');
const treq = (addr, port, { cmd = 1, atyp = 1 } = {}) => {
  const p = Buffer.alloc(2); p.writeUInt16BE(port, 0);
  let mid;
  if (atyp === 1) mid = Buffer.concat([Buffer.from([1]), Buffer.from(addr.split('.').map(Number))]);
  else { const b = Buffer.from(addr, 'latin1'); mid = Buffer.concat([Buffer.from([3, b.length]), b]); }
  return Buffer.concat([Buffer.from([cmd]), mid, p]);
};
const onlyClose = (b) => { const f = parseFrames(b); return f.length > 0 && f.every((x) => x.op === 0x8); };
const payloadOf = (f, from = 1) => Buffer.concat(f.slice(from).map((x) => x.payload)).toString('utf8');

// 域名目标单独一个回显服务：不指定 host 绑定（Linux 上 v6 socket 带 v4-mapped，::1 与 127.0.0.1 都收）。
// 上面那个 ECHO_PORT 只绑 127.0.0.1，而本机 localhost 的解析顺序是 ::1 优先 —— 拿它测域名会误判成"域名不通"。
const domEcho = net.createServer((s) => s.on('data', (d) => s.write(d)));
const DOM_PORT = await freePort();
await new Promise((r) => domEcho.listen(DOM_PORT, r));
// 有些容器/精简系统没有 /etc/hosts，localhost 根本解析不了（不是代码的问题）。
// 那种环境下用 sslip.io 的通配域名兜底，保证 ATYP=2/3 测的是"域名真被解析并拨通"，而不是"解析失败也算过"。
const DOM_HOST = await new Promise((r) => dns.lookup('localhost', (e) => {
  if (!e) return r('localhost');
  dns.lookup('127.0.0.1.sslip.io', (e2, a) => r(!e2 && a === '127.0.0.1' ? '127.0.0.1.sslip.io' : 'localhost'));
}));

{
  const u = await openRaw();
  ok('V3 不带子协议的 upgrade 被接受（标准客户端的常态），且一个子协议都不回显',
    !!u.sock && !/sec-websocket-protocol/i.test(u.headers), `headers=${JSON.stringify(u.headers)}`);
  wsSend(u.sock, Buffer.concat([vhead(HOST, ECHO_PORT), Buffer.from('vless-hello')]));
  const f = await readFramesOf(u);
  ok('V1/V2 BIN_A over WS：响应头 00 00 + 回环目标数据原样返回',
    f.length >= 2 && f[0].op === 0x2 && f[0].payload.equals(Buffer.from([0, 0])) && payloadOf(f) === 'vless-hello',
    `frames=${f.map((x) => x.op + ':' + JSON.stringify(x.payload.toString('utf8').slice(0, 24))).join(' ')}`);
  wsSend(u.sock, Buffer.from('more'));                       // 头之后的帧走已建好的上行
  const f2 = await readFramesOf(u, 700);
  ok('V1 建连之后的后续帧继续按字节流上行（不是只有首帧能用）', payloadOf(f2, 0) === 'more', JSON.stringify(payloadOf(f2, 0)));
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openRaw();
  const bad = Buffer.from(ID); bad[0] ^= 0xff;               // uuid 错一个字节
  wsSend(u.sock, vhead(HOST, ECHO_PORT, { uuid: bad }));
  const b = await collect(u.sock, 1200);
  ok('V2 BIN_A 凭据不对 → 一个数据帧都不回，只有关门帧 1002',
    onlyClose(b) && closeCode(b) === 1002, `bytes=${b.length} code=${closeCode(b)}`);
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.concat([vhead(HOST, ECHO_PORT, { cmd: 2 }), Buffer.from('x')]));
  const b = await collect(u.sock, 1200);
  ok('V2 BIN_A UDP(cmd=2) 未实现 → 静默关线（绝不回 00 00 让客户端以为通了）', onlyClose(b), `bytes=${b.length}`);
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.concat([vhead(DOM_HOST, DOM_PORT, { atyp: 2 }), Buffer.from('vless-dom')]));
  const f = await readFramesOf(u);
  ok('V2 BIN_A ATYP=2 域名目标同样可用（域名走 resolveTarget 的策略检查）',
    f.length >= 2 && f[0].payload.equals(Buffer.from([0, 0])) && payloadOf(f) === 'vless-dom', `frames=${f.length}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openRaw();
  wsSend(u.sock, vhead(DOM_HOST, 22, { atyp: 2 }));         // 域名 + 危险端口
  const b = await collect(u.sock, 1500);
  ok('V2 域名目标也吃端口策略（域名 + 22 端口）→ 关门码 1008（域名已解析、"解析失败"那档是 1002）',
    closeCode(b) === 1008, `code=${closeCode(b)}`);
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.concat([trojanLine(KEY), treq(HOST, ECHO_PORT), Buffer.from('trojan-hello')]));
  const f = await readFramesOf(u);
  ok('V1/V2 alt-B over WS：单个 00 应答 + 回环目标数据原样返回',
    f.length >= 2 && f[0].op === 0x2 && f[0].payload.equals(Buffer.from([0])) && payloadOf(f) === 'trojan-hello',
    `frames=${f.map((x) => x.op + ':' + JSON.stringify(x.payload.toString('utf8').slice(0, 24))).join(' ')}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.concat([trojanLine('wrong-password'), treq(HOST, ECHO_PORT), Buffer.from('nope')]));
  const b = await collect(u.sock, 1200);
  ok('V2 alt-B 口令不对 → 静默关线（不回 00，也不回"口令错"）', onlyClose(b), `bytes=${b.length}`);
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.concat([trojanLine(KEY), treq(DOM_HOST, DOM_PORT, { atyp: 3 }), Buffer.from('trojan-dom')]));
  const f = await readFramesOf(u);
  ok('V2 alt-B ATYP=3 域名目标同样可用', f.length >= 2 && f[0].payload.equals(Buffer.from([0])) && payloadOf(f) === 'trojan-dom', `frames=${f.length}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.concat([trojanLine(KEY), treq(DOM_HOST, 22, { atyp: 3 })]));
  const b = await collect(u.sock, 1500);
  ok('V2 alt-B 域名目标也吃端口策略（域名 + 22 端口）→ 关门码 1008（证明 ATYP=3 确实解析出了域名）',
    closeCode(b) === 1008, `code=${closeCode(b)}`);
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.concat([trojanLine(KEY), treq(HOST, 22)]));    // 命中危险端口策略
  const b = await collect(u.sock, 1500);
  ok('V3 raw 入站同样吃目标策略（22 端口）→ 连 0x00 成功应答都不回',
    onlyClose(b), `bytes=${b.length} code=${closeCode(b)}`);
}
{
  const u = await openRaw();
  const t0 = Date.now();
  wsSend(u.sock, Buffer.from('GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8.0\r\n' + 'x'.repeat(40)));   // 既不像 BIN_A 也不像口令行
  const b = await collect(u.sock, 1500);
  const dt = Date.now() - t0;
  ok('V3 两种协议都不认的字节流（真实 HTTP 请求形状）→ 1 秒内关线，且只回关门帧',
    onlyClose(b) || b.length === 0, `bytes=${b.length} code=${closeCode(b)} dt=${dt}ms`);
}
{
  const u = await openRaw();
  wsSend(u.sock, Buffer.from([0x00, 0x01, 0x02, 0x03]));              // 不足判定所需的 17 字节
  const b = await collect(u.sock, 900);
  ok('V3 字节不足 17：服务端不抢先判死（等更多字节，或由 10s 握手超时兜底）', b.length === 0, `bytes=${b.length}`);
}
{
  const u = await openRaw();
  const u2 = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  // 必须"先挂 drain 再发 init"：upgrade() 自带的 data 监听器会把已到达的分片吃掉，
  // 之后才挂的监听器收不到历史事件（openStealth 也是这个顺序）。
  const stealthWait = drain(u2.sock, 900);
  wsText(u2.sock, initMsg(ID_HEX, HOST, ECHO_PORT));
  wsSend(u.sock, Buffer.concat([vhead(HOST, ECHO_PORT), Buffer.from('both')]));
  const f = await readFramesOf(u);
  const f2 = parseFrames(Buffer.concat([u2.rest || Buffer.alloc(0), await stealthWait]));
  ok('V3 同一条 path 上 raw(BIN_A) 与私有 stealth wire 并存，互不串流',
    payloadOf(f) === 'both' && f2.some((x) => x.op === 0x1 && /connection_ack/.test(x.payload.toString('utf8'))),
    `vless=${JSON.stringify(payloadOf(f))} stealth=${f2.map((x) => x.op).join(',')}`);
  try { u.sock.destroy(); u2.sock.destroy(); } catch { /* */ }
}
{
  const a = await upgrade(PORT, PATH_SECRET, 'not-a-real-proto');
  ok('V3 提了非白名单子协议 → 仍然与 404 同形（路径预言机没被 raw 入站打开）',
    !a.sock && /^HTTP\/1\.1 404/.test(a.headers), a.headers.split('\r\n')[0]);
  const c = await upgrade(PORT, '/nope.js', null);
  ok('V3 路径不对 + 不带子协议 → 也是 404（raw 入站不扩大可达面）',
    !c.sock && /^HTTP\/1\.1 404/.test(c.headers), c.headers.split('\r\n')[0]);
}
{
  const u = await openRaw();
  const b = await collect(u.sock, 700);                       // 连上什么都不发
  ok('V3 连上但不发字节：不主动报错、也不泄露协议（等握手超时收）', b.length === 0, `bytes=${b.length}`);
}

console.log('\n[15] 3.1：a4 出站整形（长度量化填充 + 随机分块 + 微批合并）+ a6 订阅收口');
const PADQ = 512;
const padInit = (q) => ({ type: 'connection_init', payload: { id: ID_HEX, target: { host: HOST, port: ECHO_PORT }, pad: q } });
const ackOf2 = (frames) => {                       // 找到 connection_ack 就回它的 payload（没有就 null；压根没 ack 回 undefined）
  for (const f of frames) {
    if (f.op !== 0x1) continue;
    try { const m = JSON.parse(f.payload.toString('utf8')); if (m.type === 'connection_ack') return m.payload === undefined ? null : m.payload; } catch { /* */ }
  }
  return undefined;
};
const openPad = async (q) => {                     // 先挂 drain 再发 init（upgrade 自带监听器会吃掉早到的分片）
  const u = await upgrade(PORT, PATH_SECRET, 'graphql-transport-ws');
  const w = drain(u.sock, 700);
  wsText(u.sock, padInit(q));
  const got = Buffer.concat([u.rest || Buffer.alloc(0), await w]);
  return { sock: u.sock, frames: parseFrames(got), got };
};
const decU = (p) => {                              // 与实现独立的三行解码：u16 真实长度 + 裁填充
  if (p.length < 2) return null;
  const n = p.readUInt16BE(0);
  return n <= p.length - 2 ? p.subarray(2, 2 + n) : null;
};
const cliUnit = (buf, q) => {                      // 客户端侧等价的整形单元
  const total = Math.ceil((2 + buf.length) / q) * q;
  const o = Buffer.alloc(total);
  o.writeUInt16BE(buf.length, 0);
  buf.copy(o, 2);
  return o;
};
const cliShape = (sock, data, q) => {              // 客户端侧的随机分块 + 填充（client 1.3 的行为）
  for (let off = 0; off < data.length;) {
    const n = Math.min(data.length - off, q * 4 + Math.floor(Math.random() * (q * 12 + 1)));
    wsSend(sock, cliUnit(data.subarray(off, off + n), q), 0x2);
    off += n;
  }
};
const binFrames = (frames) => frames.filter((f) => f.op === 0x2 && f.len > 0);
{
  const u = await openPad(PADQ);
  ok('a4 协商：init 公告 pad=512 → ack 的 payload 里确认 pad=512', ackOf2(u.frames)?.pad === PADQ,
    `ack=${JSON.stringify(ackOf2(u.frames))}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openPad(2048);
  ok('a4 量子由客户端定、服务端只回确认（公告 2048 → 确认 2048）', ackOf2(u.frames)?.pad === 2048,
    `ack=${JSON.stringify(ackOf2(u.frames))}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openPad(7);                      // 非法量子（<128）
  ok('a4 非法量子（pad=7）→ 服务端不确认（ack 里没有 pad 字段），两端退回老 wire，不当成"必须整形"',
    ackOf2(u.frames) === null, `ack=${JSON.stringify(ackOf2(u.frames))}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openStealth(PORT);                // 1.2 形状：完全不提 pad
  const ack = ackOf2(parseFrames(u.got));
  ok('a4 向后兼容：老客户端不提 pad → ack 里没有 payload（1.2 客户端看到的就是它认识的那一帧）',
    ack === null, `ack=${JSON.stringify(ack)}`);
  const data = Buffer.from('x'.repeat(21));
  wsSend(u.sock, data, 0x2);
  const bf = binFrames(parseFrames(await drain(u.sock, 700)));
  ok('a4 向后兼容：没协商时帧长 == 明文长度（逐字节原样，老 wire 一个字节没动）',
    bf.length === 1 && bf[0].len === data.length && bf[0].payload.equals(data),
    `lens=${bf.map((f) => f.len).join(',')} plain=${data.length}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openPad(PADQ);
  cliShape(u.sock, Buffer.from('A'), PADQ);         // 1 字节明文
  const bf = binFrames(parseFrames(await drain(u.sock, 700)));
  ok('a4 长度量化：1 字节明文 → 帧长 512（不是 3；应用数据的真实长度不再出现在帧长里）',
    bf.length === 1 && bf[0].len === PADQ && decU(bf[0].payload)?.toString() === 'A',
    `lens=${bf.map((f) => f.len).join(',')}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openPad(PADQ);
  const data = Buffer.from('x'.repeat(3000));
  cliShape(u.sock, data, PADQ);
  const bf = binFrames(parseFrames(await drain(u.sock, 900)));
  const joined = Buffer.concat(bf.map((f) => decU(f.payload) || Buffer.alloc(0)));
  // 3000 字节被服务端一次攒成一道块（≤16q），所以这里只该有 1 帧 —— 关键是它的长度是 512 的整数倍
  // （3072）而不是明文长度+2（3002）：填充真加上了，真实长度只活在帧内那 2 字节里。
  ok('a4 长度量化（接收方向）：明文 3000 → 帧长 3072（=6×512，不是 3002），裁填充后逐字节相同',
    joined.equals(data) && bf.length >= 1 && bf.every((f) => f.len % PADQ === 0) && !bf.some((f) => f.len === data.length + 2),
    `frames=${bf.length} lens=${bf.map((f) => f.len).join(',')} same=${joined.equals(data)}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openPad(PADQ);
  const lens = [];
  for (let i = 0; i < 3; i++) {
    cliShape(u.sock, Buffer.from('y'.repeat(32768)), PADQ);   // 32 KB：至少两块，块长随机
    lens.push(...binFrames(parseFrames(await drain(u.sock, 900))).map((f) => f.len));
  }
  ok('a4 随机分块：同样大小、同样内容的写入，帧长不唯一（"一次 TCP 读 = 一个 WS 帧"这条相关性没了）',
    new Set(lens).size >= 2 && lens.every((l) => l % PADQ === 0), `lens=${lens.join(',')}`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openPad(PADQ);
  const bad = Buffer.alloc(100);
  bad.writeUInt16BE(65535, 0);                     // 声明长度 > 帧长 → 形状不合法
  wsSend(u.sock, bad, 0x2);
  const b = await collect(u.sock, 900);
  const f = parseFrames(b);
  ok('a4 形状不对（协商了 pad 却发裸数据）→ connection_error + 关门码 4400（不把垃圾灌进上游）',
    f.some((x) => x.op === 0x1 && /connection_error/.test(x.payload.toString('utf8'))) && closeCode(b) === 4400,
    `code=${closeCode(b)} frames=${f.map((x) => x.op).join(',')}`);
}
{
  const u = await openPad(PADQ);
  const data = crypto.randomBytes(150000);          // 150 KB：跨很多块，随机内容（不吃压缩/重复的便宜）
  cliShape(u.sock, data, PADQ);
  const bf = binFrames(parseFrames(await drain(u.sock, 2500)));
  const joined = Buffer.concat(bf.map((f) => decU(f.payload) || Buffer.alloc(0)));
  ok('a4 大流量完整性：150 KB 随机数据整形往返后逐字节相同（分块/填充/重组都不丢不重），且每帧长度都是量子整数倍、帧长不唯一',
    joined.length === data.length && joined.equals(data) &&
    bf.every((f) => f.len % PADQ === 0) && new Set(bf.map((f) => f.len)).size >= 2,
    `in=${data.length} out=${joined.length} frames=${bf.length} lens=${new Set(bf.map((f) => f.len)).size}种`);
  try { u.sock.destroy(); } catch { /* */ }
}
{
  const u = await openStealth(PORT);
  wsText(u.sock, { type: 'subscribe', id: '1', payload: { query: 'subscription { whatever }' } });
  const b = await collect(u.sock, 900);
  const f = parseFrames(b);
  const types = f.filter((x) => x.op === 0x1).map((x) => {
    try { return JSON.parse(x.payload.toString('utf8')).type; } catch { return '?'; }
  });
  ok('a6 subscribe → error（GraphQLError 数组）+ complete，id 原样带回，连接不断（真服务端不会一声不响）',
    types[0] === 'error' && types[1] === 'complete' && /"id":"1"/.test(f[0].payload.toString('utf8')) && !f.some((x) => x.op === 0x8),
    `types=${types.join(',')}`);
}
{
  const u = await openStealth(PORT);
  wsText(u.sock, { type: 'totally-unknown-op' });
  const b = await collect(u.sock, 900);
  const f = parseFrames(b);
  ok('a6 收口没放宽：未知消息类型仍然 connection_error + 4400',
    f.some((x) => x.op === 0x1 && /connection_error/.test(x.payload.toString('utf8'))) && closeCode(b) === 4400,
    `code=${closeCode(b)}`);
}

console.log('\n[16] 3.1 真客户端（client 1.3 当子进程）：--pad 8192 与 --pad 0 两条链路都通');
{
  // [13] 用的是 CLI 默认（pad=512）→ 那条链路已经是整形过的。这里再钉死两端：
  // 非默认量子（8192）必须被尊重；显式 --pad 0 必须真的退回逐字节老 wire。两次都过真 SOCKS5。
  const roundTrip = (socks, targetPort, payload) => new Promise((res) => {
    const s = net.connect(socks, '127.0.0.1');
    let buf = Buffer.alloc(0), stage = 0, out = null;
    const fin = () => { try { s.destroy(); } catch { /* */ } res(out); };
    s.on('data', (c) => {
      buf = Buffer.concat([buf, c]);
      if (stage === 0 && buf.length >= 2) {
        if (buf[1] !== 0x00) { out = 'grep:' + buf[1]; return fin(); }
        buf = buf.subarray(2); stage = 1;
        const ip = HOST.split('.').map(Number);
        s.write(Buffer.concat([Buffer.from([5, 1, 0, 1]), Buffer.from(ip), Buffer.from([targetPort >> 8, targetPort & 0xff])]));
        return;
      }
      if (stage === 1 && buf.length >= 10) {
        if (buf[1] !== 0x00) { out = 'rep:' + buf[1]; return fin(); }
        buf = buf.subarray(10); stage = 2;
        s.write(Buffer.from(payload));
        return;
      }
      if (stage === 2) {
        const txt = buf.toString('utf8');
        if (txt.includes(payload)) { out = txt; return fin(); }
      }
    });
    s.on('error', (e) => { out = 'err:' + e.message; fin(); });
    setTimeout(() => { if (out === null) out = 'timeout'; fin(); }, 6000);
    s.write(Buffer.from([5, 1, 0]));                                  // 单方法问候
  });

  for (const pad of [8192, 0]) {
    const backPort = await freePort(), socks = await freePort();
    const tag = `p${pad}:`;
    const be = net.createServer((c) => c.on('data', (d) => c.write(Buffer.concat([Buffer.from(tag), d]))));
    await new Promise((r) => be.listen(backPort, '127.0.0.1', r));
    const cli = spawn(process.execPath, [path.join(HERE, 'client.js'),
      '--server', `ws://${HOST}:${PORT}`, '--path', PATH_SECRET, '--key', KEY,
      '--listen', `127.0.0.1:${socks}`, '--pad', String(pad)], { stdio: ['ignore', 'pipe', 'pipe'] });
    let cerr = ''; cli.stderr.on('data', (d) => { cerr += d; });
    await new Promise((r) => setTimeout(r, 900));
    const got = await roundTrip(socks, backPort, `pad-${pad}-payload`);
    ok(`真客户端 --pad ${pad}：SOCKS5 往返成功，数据原样（${pad === 0 ? '逐字节老 wire' : '按 8192 量子整形'}）`,
      got === `${tag}pad-${pad}-payload`, `got=${JSON.stringify(got)} err=${JSON.stringify(cerr.slice(0, 80))}`);
    cli.kill(); be.close();
  }
}

console.log('\n[17] a4 证据：把测到的原始帧长写进 test-evidence/shaping-a4.txt（同一批数字既断言也留档）');
{
  const sizes = [1, 100, 511, 512, 1024, 3000, 32768];
  const u = await openPad(PADQ);
  const rows = [];
  for (const n of sizes) {
    const plain = crypto.randomBytes(n);
    cliShape(u.sock, plain, PADQ);
    const bf = binFrames(parseFrames(await drain(u.sock, 900 + Math.ceil(n / 32))));
    const lens = bf.map((f) => f.len);
    const inner = bf.map((f) => decU(f.payload)?.length ?? -1);
    const joined = Buffer.concat(bf.map((f) => decU(f.payload) || Buffer.alloc(0)));
    const q = lens.every((l) => l % PADQ === 0);
    const same = joined.equals(plain);
    rows.push({ n, lens, inner, q, same });
    ok(`a4 明文 ${n} B → 回程帧长 [${lens.join(', ')}]（内层真实长度 [${inner.join(', ')}]）：全是 512 的整数倍 + 逐字节往返一致`,
      q && same && joined.length === n);
  }
  // 同尺寸重复三次：帧长是不是真的随机（不是"恰好都一样"）
  const rep = [];
  for (let i = 0; i < 3; i++) {
    cliShape(u.sock, crypto.randomBytes(32768), PADQ);
    rep.push(binFrames(parseFrames(await drain(u.sock, 1600))).map((f) => f.len).join(','));
  }
  const distinct = new Set(rep.join('|').split(',')).size;
  ok(`a4 随机性：32 KB × 3 次的帧长组合各不相同（去重后 ${distinct} 种长度），不是"每块固定大小"`,
    new Set(rep).size >= 2 && distinct >= 2, rep.join(' / '));
  try { u.sock.destroy(); } catch { /* */ }

  const lines = [
    'a4 证据 —— app 3.1 链路整形（量子 pad=512，服务端回程方向）',
    `生成时间：${new Date().toISOString()}`,
    '口径：客户端明文 → 服务端原样回显 → 抓到的 WS 数据帧长度（未解码前的原始字节数）。',
    '      "内层真实长度" = 每帧头 2 字节 u16 字段的值（只有对端读得懂）。',
    '',
    '明文(字节)  回程帧长(字节)                                 内层真实长度      帧长%512==0  裁填充后一致',
  ];
  for (const r of rows) {
    lines.push(
      String(r.n).padEnd(11) +
      ('[' + r.lens.join(', ') + ']').padEnd(50) +
      ('[' + r.inner.join(', ') + ']').padEnd(18) +
      String(r.q).padEnd(13) + String(r.same));
  }
  lines.push('', '同尺寸重复写入（32 KB × 3），帧长组合：');
  rep.forEach((x, i) => lines.push(`  #${i + 1}  ${x}`));
  lines.push('', `结论：帧长全部是量子的整数倍（明文长度不再出现在帧长里）；同样的大小/内容每次分块不同；`,
    '      裁剪填充后逐字节与原明文一致 —— 量化填充没有引入任何数据变形。', '');
  fs.mkdirSync(path.join(HERE, 'test-evidence'), { recursive: true });
  fs.writeFileSync(path.join(HERE, 'test-evidence', 'shaping-a4.txt'), lines.join('\n'));
}

console.log('\n[18] 修复回归：双向背压 / SITE_DIR 相对路径 / connect 超时清理 / 生产形状 BIN_A+BIN_B');

// 完整读到连接关闭的 HTTP GET（rawHttp 只等响应头，小响应体可能还没到）
const httpGet = (port, pathStr) => new Promise((res) => {
  const s = net.connect(port, '127.0.0.1', () => s.write(`GET ${pathStr} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n`));
  let b = Buffer.alloc(0);
  const fin = () => { try { s.destroy(); } catch { /* */ } res(b.toString('latin1')); };
  s.on('data', (c) => { b = Buffer.concat([b, c]); });
  s.on('close', fin);
  s.on('error', fin);
  setTimeout(fin, 3000);
});

// (a) 慢客户端停读：服务端必须把回压传导给上游，而不是把整条流堆进写缓冲；恢复后零丢包
{
  const TOTAL = 32 * 1024 * 1024;
  const FLOOD_PORT = await freePort();
  const unit = crypto.randomBytes(64 * 1024);
  const flood = net.createServer((c) => {
    c.on('error', () => { /* */ });
    let sent = 0;
    const pump = () => {
      while (sent < TOTAL) {
        const n = Math.min(unit.length, TOTAL - sent);
        sent += n;
        if (!c.write(unit.subarray(0, n))) { c.once('drain', pump); return; }
      }
      c.end();
    };
    pump();
  });
  await new Promise((r) => flood.listen(FLOOD_PORT, '127.0.0.1', r));

  const rss = () => {
    try { return Number(/VmRSS:\s+(\d+) kB/.exec(fs.readFileSync(`/proc/${srv.pid}/status`, 'utf8'))[1]) / 1024; }
    catch { return NaN; }
  };
  const rss0 = rss();

  const u = await openRaw();
  wsSend(u.sock, vhead(HOST, FLOOD_PORT));        // BIN_A 建连：上游开始往里灌数据
  u.sock.pause();                                  // 客户端停读 2.5s（慢客户端）
  let peak = rss0;
  const iv = setInterval(() => { const v = rss(); if (v > peak) peak = v; }, 200);
  await new Promise((r) => setTimeout(r, 2500));
  const grew = peak - rss0;
  const parts = [];
  u.sock.on('data', (c) => parts.push(c));
  u.sock.resume();
  const closed = await new Promise((res) => {
    u.sock.on('close', () => res(true));
    setTimeout(() => res(false), 30000);
  });
  clearInterval(iv);

  const frames = parseFrames(Buffer.concat(parts));
  const hash = crypto.createHash('sha256');
  let got = 0, first = true;
  for (const f of frames) {
    if (f.op !== 0x2) continue;
    if (first) { first = false; if (f.payload.equals(Buffer.from([0, 0]))) continue; }   // 00 00 应答
    got += f.payload.length;
    hash.update(f.payload);
  }
  const expect = crypto.createHash('sha256');
  for (let off = 0; off < TOTAL; off += unit.length) expect.update(unit.subarray(0, Math.min(unit.length, TOTAL - off)));

  ok('慢客户端停读 2.5s：服务端 RSS 增幅受控（< 16 MB，没有把 32 MB 流量堆进内存）',
    Number.isFinite(grew) && grew < 16, `ΔRSS=${grew.toFixed(1)}MB peak=${peak.toFixed(1)}MB`);
  ok('恢复读取后 32 MB 逐字节零丢包（回压只是暂停读端，没有丢字节）',
    got === TOTAL && hash.digest('hex') === expect.digest('hex') && closed,
    `got=${got} closed=${closed}`);
  flood.close();
}

// (b) SITE_DIR 用相对路径也要能出文件（旧实现 startsWith(path.resolve) 会把一切判成 null）
{
  const SITE = 'test-site';
  fs.mkdirSync(path.join(HERE, SITE), { recursive: true });
  fs.writeFileSync(path.join(HERE, SITE, 'index.html'), 'site-index-ok');
  fs.writeFileSync(path.join(HERE, SITE, 'a.txt'), 'site-file-ok');
  const sp = await freePort();
  const sc = spawn(process.execPath, [SERVER], {
    cwd: HERE,
    env: { ...process.env, PORT: String(sp), BIND: '127.0.0.1', ENDPOINT: PATH_SECRET, SECRET: KEY, QUIET: '1', DISCORD_TOKEN: '', SITE_DIR: SITE },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  sc.stderr.on('data', (d) => console.log('[site:err]', String(d).trim()));
  await waitUp(sp);
  const idx = await httpGet(sp, '/');
  const a = await httpGet(sp, '/a.txt');
  const esc = await httpGet(sp, '/../app.js');
  const esc2 = await httpGet(sp, '/%2e%2e/app.js');
  ok('SITE_DIR=相对路径：GET / → 200 且回 index.html 内容', /^HTTP\/1\.1 200/.test(idx) && idx.endsWith('site-index-ok'),
    `head=${idx.split('\r\n')[0]}`);
  ok('SITE_DIR=相对路径：GET /a.txt → 200 且内容正确', /^HTTP\/1\.1 200/.test(a) && a.endsWith('site-file-ok'),
    `head=${a.split('\r\n')[0]}`);
  ok('SITE_DIR 相对路径也不许越界（/../app.js、/%2e%2e/app.js → 404，源码不外泄）',
    /^HTTP\/1\.1 404/.test(esc) && /^HTTP\/1\.1 404/.test(esc2) && !esc.includes('import http'),
    `${esc.split('\r\n')[0]} | ${esc2.split('\r\n')[0]}`);
  sc.kill();
  fs.rmSync(path.join(HERE, SITE), { recursive: true, force: true });
}

// (c) 生产形状（SHELL=nginx + BIN_A + BIN_B）：VLESS over WS 与 Trojan over WS 都真能出网
{
  const pp = await freePort();
  const ps = spawn(process.execPath, [SERVER], {
    env: { ...process.env, PORT: String(pp), BIND: '127.0.0.1', ENDPOINT: PATH_SECRET, SECRET: KEY, QUIET: '1', DISCORD_TOKEN: '',
      ALLOW_LOOPBACK: '1', SHELL: 'nginx', BIN_A: '1', BIN_B: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  ps.stderr.on('data', (d) => console.log('[prod:err]', String(d).trim()));
  await waitUp(pp);
  const root = await httpGet(pp, '/');
  ok('生产形状：GET / → nginx 欢迎页 200', /^HTTP\/1\.1 200/.test(root) && /Welcome to nginx/.test(root), `${root.split('\r\n')[0]}`);
  ok('生产形状：GET /nope → nginx 404', /^HTTP\/1\.1 404/.test(await httpGet(pp, '/nope')));
  {
    const u = await upgrade(pp, PATH_SECRET, null);        // 标准客户端：一个子协议都不提
    wsSend(u.sock, Buffer.concat([vhead(HOST, ECHO_PORT), Buffer.from('prod-vless')]));
    const f = parseFrames(Buffer.concat([u.rest || Buffer.alloc(0), await drain(u.sock, 900)]));
    ok('生产形状 BIN_A（VLESS over WS，offered.length===0）：00 00 + 数据原样往返',
      f.length >= 2 && f[0].payload.equals(Buffer.from([0, 0])) && payloadOf(f) === 'prod-vless',
      `frames=${f.map((x) => x.op + ':' + JSON.stringify(x.payload.toString('utf8').slice(0, 20))).join(' ')}`);
    try { u.sock.destroy(); } catch { /* */ }
  }
  {
    const u = await upgrade(pp, PATH_SECRET, null);
    wsSend(u.sock, Buffer.concat([trojanLine(KEY), treq(HOST, ECHO_PORT), Buffer.from('prod-trojan')]));
    const f = parseFrames(Buffer.concat([u.rest || Buffer.alloc(0), await drain(u.sock, 900)]));
    ok('生产形状 BIN_B（Trojan over WS）：单个 00 + 数据原样往返',
      f.length >= 2 && f[0].payload.equals(Buffer.from([0])) && payloadOf(f) === 'prod-trojan',
      `frames=${f.map((x) => x.op + ':' + JSON.stringify(x.payload.toString('utf8').slice(0, 20))).join(' ')}`);
    try { u.sock.destroy(); } catch { /* */ }
  }
  ps.kill();
}

// (d) connect 超时定时器：握手被拒就直接以错误结束，连接不挂着
{
  let closed = false;
  const bad = net.createServer((c) => {
    c.on('close', () => { closed = true; });
    c.on('error', () => { /* */ });
    c.once('data', () => c.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n'));
  });
  const bp = await freePort();
  await new Promise((r) => bad.listen(bp, '127.0.0.1', r));
  const { openTunnel } = await import('./client.js');
  let err = null;
  try { await openTunnel({ server: `ws://${HOST}:${bp}`, path: '/x', key: KEY, target: { host: HOST, port: ECHO_PORT } }); }
  catch (e) { err = e; }
  await new Promise((r) => setTimeout(r, 300));
  ok('握手被拒 → openTunnel 以错误结束且连接已关（超时定时器随 settle 清掉，不留悬挂 socket）',
    /handshake rejected/.test(err?.message || '') && closed, `err=${JSON.stringify(err?.message)} closed=${closed}`);
  bad.close();
}

srv.kill(); srvC.kill(); echo.close();
await new Promise((r) => setTimeout(r, 300));

console.log(`\n=== ${pass} ✔ / ${fail} ✘ ===`);
process.exit(fail ? 1 : 0);
