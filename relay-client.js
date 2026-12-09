#!/usr/bin/env node
/**
 * relay-client 1.2 —— dc-bot 2.4 配套客户端（零依赖）
 *
 * 干两件事：本机开一个 SOCKS5（或固定转发器），把每条连接套进一条 WebSocket，
 * 让 dc-bot 那端去 dial 真正的目标。
 *
 * 1.3 相对 1.2：
 *   - 默认 User-Agent 换成常见 Chrome UA（'dc-bot/2.4' 等于在握手头里自报身份）；--ua 仍可覆盖
 *   - SOCKS5 请求校验 CMD：只接 CONNECT(1)；UDP ASSOCIATE(3)/BIND(2) 回 [5,7,...] 并关连接，
 *     以前不分 CMD 一律当成 TCP CONNECT 去拨号
 *   - 双向背压：write() 返回 false 时 pause 入向、对端 drain 后 resume（SOCKS5 与固定转发都改）
 *   - 不再声明 Sec-WebSocket-Extensions: permessage-deflate：本端没有 RSV1 解压实现，
 *     反代/CDN 一旦真的协商成压缩帧，readFrame 会把 deflate 流当明文解析，隧道直接坏掉
 *
 * 1.2 相对 1.1：
 *   - 服务端拒绝改成 close 4403/4408/4429（不再有 connection_error 帧），本端把 close 码与
 *     原因串带进错误信息，就绪前被拒不再干等 15s 超时
 *   - SOCKS5 问候按 NMETHODS 变长解析（1.1 写死跳 2 字节，curl 发 NMETHODS=2 时整条请求错位）
 *   - CONNECT 头同段携带的首包、以及拨号期间（DNS/TLS/init 往返）写来的字节都进 spool 不丢
 *
 * 用法：
 *   node relay-client.js --server ws://1.2.3.4:8080  --path /xxxx.js --key <APP_HASH>
 *   node relay-client.js --server wss://your.domain  --path /xxxx.js --key <APP_HASH>   # 走 443/TLS
 *   node relay-client.js ... --listen 127.0.0.1:1080            # SOCKS5（默认）
 *   node relay-client.js ... --target example.com:443           # 固定转发：让本机某端口直通该目标
 * 参数：--insecure 跳过 TLS 证书校验（自签证书时用）；--v1 用 v1 的 wire 格式（服务端要 MODE=legacy）
 *       --ua <字符串> 自定 User-Agent（默认一段常见 Chrome UA）
 *
 * 2.4 的 wire（与 2.0–2.3 不兼容，须与服务端同版本配对）：
 *   握手头只报一个合法 subprotocol，不塞任何数据；101 之后发
 *   {"type":"connection_init","payload":{id,target}}，收到 {"type":"connection_ack"} 才算就绪；
 *   隧道数据一律走二进制帧，协议保活是文本帧 {"type":"ping"} / {"type":"pong"}；
 *   任何拒绝都是带原因串的 close（4403 / 4408 / 4429 / 4400）。
 */

import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

/* ------------------------------------------------------------------ 参数 */

function parseArgs(argv) {
  const o = { listen: '127.0.0.1:1080', v1: false, insecure: false, verbose: false };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const k = a.slice(2);
    if (k === 'v1') o.v1 = true;
    else if (k === 'insecure') o.insecure = true;
    else if (k === 'verbose') o.verbose = true;
    else o[k] = argv[++i];
  }
  return o;
}

const V = (m) => { console.error('[client]', m); };

// 默认 UA：握手请求头里出现 'dc-bot/2.4' 等于自报身份，用浏览器同款字符串。--ua 仍可覆盖。
const DEFAULT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/* ------------------------------------------------------- 与 dc-bot.js 同源 */

const addrKind = (addr) => {
  const fam = net.isIP(addr);
  if (fam === 4) return { kind: 1, mid: Buffer.from(addr.split('.').map(Number)) };
  if (fam === 6) {
    const groups = addr.split(':');
    const head = groups.slice(0, groups.indexOf('') === -1 ? 8 : groups.indexOf(''));
    const tail = groups.indexOf('') === -1 ? [] : groups.slice(groups.indexOf('') + 1);
    const fill = 8 - (head.length + tail.length);
    const full = [...head, ...Array(Math.max(0, fill)).fill('0'), ...tail].slice(0, 8);
    const b = Buffer.alloc(16);
    full.forEach((g, i) => b.writeUInt16BE(parseInt(g || '0', 16) & 0xffff, i * 2));
    return { kind: 3, mid: b };
  }
  const b = Buffer.from(addr, 'latin1');
  return { kind: 2, mid: Buffer.concat([Buffer.from([b.length]), b]) };
};

function buildHead(id, addr, port) {
  const { kind, mid } = addrKind(addr);
  const p = Buffer.alloc(2); p.writeUInt16BE(port, 0);
  return Buffer.concat([Buffer.from([1]), id, Buffer.from([0]), Buffer.from([1]), p, Buffer.from([kind]), mid]);
}

function readFrame(b, max = 1 << 20) {
  if (b.length < 2) return null;
  const op = b[0] & 0x0f, fin = !!(b[0] & 0x80), masked = !!(b[1] & 0x80);
  let len = b[1] & 0x7f, off = 2;
  if (len === 126) { if (b.length < 4) return null; len = b.readUInt16BE(2); off = 4; }
  else if (len === 127) { if (b.length < 10) return null; len = Number(b.readBigUInt64BE(2)); off = 10; }
  if (len > max || (op >= 0x8 && len > 125)) return { err: 'bad' };
  const moff = off + (masked ? 4 : 0);
  if (b.length < moff + len) return null;
  const payload = Buffer.from(b.subarray(moff, moff + len));
  if (masked) { const m = b.subarray(off, moff); for (let i = 0; i < payload.length; i++) payload[i] ^= m[i & 3]; }
  return { op, fin, payload, rest: b.subarray(moff + len) };
}

function maskFrame(op, payload) {
  const len = payload.length;
  let h;
  if (len < 126) { h = Buffer.alloc(2); h[1] = len; }
  else if (len < 65536) { h = Buffer.alloc(4); h[1] = 126; h.writeUInt16BE(len, 2); }
  else { h = Buffer.alloc(10); h[1] = 127; h.writeBigUInt64BE(BigInt(len), 2); }
  h[0] = 0x80 | op; h[1] |= 0x80;
  const m = crypto.randomBytes(4);
  const out = Buffer.from(payload);
  for (let i = 0; i < out.length; i++) out[i] ^= m[i & 3];
  return Buffer.concat([h, m, out]);
}

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const acceptKey = (k) => crypto.createHash('sha1').update(k + WS_GUID).digest('base64');

/* ---------------------------------------------------------------- 隧道对象 */

class Tunnel extends EventEmitter {
  constructor(sock, opts) {
    super();
    this.sock = sock;
    this.opts = opts;
    this.buf = Buffer.alloc(0);
    this.frag = Buffer.alloc(0);
    this.pending = [];
    this.dead = false;
    this.ready = false;      // 是否已收到服务端 ack（stealth 是 connection_ack 文本帧，v1 是 \0\0 二进制帧）
    this._initCb = null;     // #[S2b] openTunnel 的 ack/拒绝回调
    sock.on('data', (c) => this._onData(c));
    sock.on('close', () => this._die());
    sock.on('error', () => this._die());
    sock.on('drain', () => this.emit('drain'));      // #[BP] 底层写缓冲空出来 → 交给上层 resume
  }
  // #[S2b] 等 ack：ack 到达或连接被关，回调一次（只回调一次）
  _waitInit(cb) { this._initCb = cb; }
  // #[F17] 建连瞬间服务端就可能把数据推来，但调用方还没挂上 data 监听 —— 先排队，挂监听时回放
  on(ev, fn) {
    const r = super.on(ev, fn);
    if (ev === 'data' && this.pending.length) {
      const p = this.pending; this.pending = [];
      queueMicrotask(() => { for (const d of p) this.emit('data', d); });
    }
    return r;
  }
  _die(info) {
    if (this.dead) return;
    this.dead = true;
    if (info) this.closeInfo = info;
    // 1.2：就绪前被关（服务端现在用 close 4403/4408/4429 拒绝，不再发错误帧）→ 立刻回调
    if (this._initCb) { const cb = this._initCb; this._initCb = null; cb({ error: this.closeInfo || null }); }
    this.emit('close');
    try { this.sock.destroy(); } catch { /* ignore */ }
  }
  // #[BP] 背压：写不动时上层要能停读、等 drain 再恢复
  write(data) {
    if (this.dead) return false;
    try { return this.sock.write(maskFrame(0x2, data)); } catch { this._die(); return false; }
  }
  pause() { if (!this.dead) { try { this.sock.pause(); } catch { /* ignore */ } } }
  resume() { if (!this.dead) { try { this.sock.resume(); } catch { /* ignore */ } } }
  end() { if (!this.dead) { try { this.sock.write(maskFrame(0x8, Buffer.from([0x03, 0xe8]))); } catch { /* ignore */ } } }
  destroy() { this._die(); }
  _onData(chunk) {
    if (this.dead) return;
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      const f = readFrame(this.buf);
      if (!f) break;
      if (f.err) return this._die();
      this.buf = f.rest;
      if (f.op === 0x8) {
        // 1.2：把 close 码/原因串带出来，就绪前被拒不至于只能等 15s 超时
        const code = f.payload.length >= 2 ? f.payload.readUInt16BE(0) : 1005;
        const reason = f.payload.length > 2 ? f.payload.subarray(2).toString('utf8') : '';
        return this._die({ code, reason });
      }
      if (f.op === 0x9) { try { this.sock.write(maskFrame(0xa, f.payload)); } catch { /* ignore */ } continue; }
      if (f.op === 0xa) continue;
      if (f.op === 0x1) {                              // #[S2b] 文本帧 = 协议层消息，不当中继数据
        let m = null;
        try { m = JSON.parse(f.payload.toString('utf8')); } catch { m = null; }
        if (!this.ready) {                             // 就绪前只认 ack（服务端拒绝是 close，不走消息帧）
          if (m && m.type === 'connection_ack') {
            this.ready = true;
            if (this.opts.verbose) V('ack: ' + f.payload.toString('utf8').slice(0, 48));
            queueMicrotask(() => this.emit('ready'));
            if (this._initCb) { const cb = this._initCb; this._initCb = null; cb(m); }
          }
          continue;
        }
        if (m && m.type === 'ping') {                  // 服务端保活：回 pong（文本）
          try { this.sock.write(maskFrame(0x1, Buffer.from('{"type":"pong"}'))); } catch { /* ignore */ }
          continue;
        }
        if (m && m.type === 'pong') continue;
        continue;                                     // 其它协议消息（subscribe 等）不算隧道数据
      }
      if (f.op !== 0x2 && f.op !== 0x0) return this._die();
      let data;
      if (!f.fin || this.frag.length) {
        this.frag = Buffer.concat([this.frag, f.payload]);
        if (!f.fin) continue;
        data = this.frag; this.frag = Buffer.alloc(0);
      } else data = f.payload;
      if (!this.ready) {
        if (this.opts.v1) {                            // v1 wire 的 ack 是 \0\0 二进制帧
          this.ready = true;
          if (this.opts.verbose) V('ack: ' + JSON.stringify(data.toString('utf8', 0, Math.min(48, data.length))));
          queueMicrotask(() => this.emit('ready'));
          continue;
        }
        continue;                                      // stealth：ack 必须是文本消息，二进制帧先到就丢
      }
      if (this.listenerCount('data')) this.emit('data', data);
      else this.pending.push(data);
    }
  }
}
/* ------------------------------------------------------------ 打开一条隧道 */

export function openTunnel(o) {
  return new Promise((resolve, reject) => {
    const u = new URL(o.server);
    const secure = u.protocol === 'wss:' || u.protocol === 'tls:';
    const port = Number(u.port || (secure ? 443 : 80));
    const host = u.hostname;
    const path = o.path || u.pathname;
    const id = o.idHex ? Buffer.from(o.idHex, 'hex') : crypto.createHash('sha256').update(o.key).digest().subarray(0, 16);
    const head = buildHead(id, o.target.host, o.target.port);

    const key = crypto.randomBytes(16).toString('base64');
    let req =
      `GET ${path} HTTP/1.1\r\n` +
      `Host: ${host}${port === 80 || port === 443 ? '' : ':' + port}\r\n` +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Key: ${key}\r\n` +
      `Sec-WebSocket-Protocol: ${o.subproto || 'graphql-transport-ws'}\r\n` +
      'Sec-WebSocket-Version: 13\r\n';
    if (o.v1) {
      // v1 wire：裸 base64 塞 subprotocol + ?ed=1（服务端需 STEALTH=0）
      req += `Sec-WebSocket-Protocol: ${head.toString('base64')}\r\n`;
      req = req.replace(`GET ${path} `, `GET ${path}${path.includes('?') ? '&' : '?'}ed=1 `);
    } else {
      // #[S2b]/[S7] 真客户端的握手头：只报一个合法 subprotocol（不再往第二个 token 里塞 blob）、
      // Origin 与 scheme 自洽。原版 "Origin: https://" 配明文 ws:// 本身就不自洽。
      // 扩展声明见下：2.4 那版报了 permessage-deflate 却不解压，已去掉（宁可不 offer）。
      // #[v5-4] 不再报 permessage-deflate：本端只搬裸帧，没有 RSV1/deflate 解压实现。
      // 真 ws 客户端默认会 offer，但"offer 了却不会解"是埋雷 —— 只要反代/CDN 真的回
      // Sec-WebSocket-Extensions: permessage-deflate，之后的数据帧就带 RSV1 且负载是 deflate 流，
      // readFrame 会把它当明文 → 整条隧道乱码。不 offer 就不存在被协商的可能。
      req += `User-Agent: ${o.ua || DEFAULT_UA}\r\n` +
        `Origin: ${secure ? 'https' : 'http'}://${host}${port === 80 || port === 443 ? '' : ':' + port}\r\n`;
    }
    req += '\r\n';

    const onConn = () => {
      sock.write(req);
      let buf = Buffer.alloc(0);
      const onData = (c) => {
        buf = Buffer.concat([buf, c]);
        const i = buf.indexOf('\r\n\r\n');
        if (i === -1) { if (buf.length > 8192) { sock.destroy(); } return; }
        const raw = buf.subarray(0, i).toString('latin1');
        const rest = buf.subarray(i + 4);
        sock.off('data', onData);
        if (!/^HTTP\/1\.1 101/.test(raw)) return reject(new Error('handshake rejected: ' + raw.split('\r\n')[0]));
        if (!/sec-websocket-accept:\s*([^\r\n]+)/i.test(raw) ||
            RegExp.$1.trim() !== acceptKey(key)) return reject(new Error('bad accept key'));
        const t = new Tunnel(sock, o);
        if (o.v1) {                                     // v1 wire：ack 是服务端推来的 \0\0，没有 init 门
          if (rest.length) sock.emit('data', rest);
          return resolve(t);
        }
        // #[S2b] 连上 ≠ 就绪：先发 connection_init（认证 id + 目标地址在 payload 里），
        // 等服务端 {"type":"connection_ack"} 才 resolve。因此调用方在 ack 之前写不出任何字节，
        // "数据抢在 ack 前面"这个顺序指纹从结构上就不可能出现。
        t._waitInit((m) => {
          if (m && m.type === 'connection_ack') return resolve(t);
          const ci = m && m.error;
          t.destroy();
          reject(new Error(ci ? `server closed ${ci.code}${ci.reason ? ' (' + ci.reason + ')' : ''}` : 'server refused'));
        });
        try {
          sock.write(maskFrame(0x1, Buffer.from(JSON.stringify({
            type: 'connection_init',
            payload: { id: id.toString('hex'), target: { host: o.target.host, port: o.target.port } },
          }))));
        } catch { t.destroy(); reject(new Error('init write failed')); }
        if (rest.length) sock.emit('data', rest);
      };
      sock.on('data', onData);
    };

    const sock = secure
      ? tls.connect({ host, port, servername: host, rejectUnauthorized: !o.insecure }, onConn)
      : net.connect({ host, port }, onConn);
    sock.setNoDelay(true);
    sock.on('error', (e) => reject(e));
    setTimeout(() => reject(new Error('connect timeout')), 15000).unref?.();
  });
}

/* --------------------------------------------------------------- SOCKS5 */

function socks5(localSock, cfg) {
  let state = 0;
  let buf = Buffer.alloc(0);
  const onData = async (c) => {
    buf = Buffer.concat([buf, c]);
    try {
      if (state === 0) {
        if (buf.length < 2) return;
        if (buf[0] !== 5) return localSock.destroy();
        if (buf.length < 2 + buf[1]) return;                     // 等齐整段问候（VER + NMETHODS + methods）
        localSock.write(Buffer.from([5, 0]));                    // 无认证
        buf = buf.subarray(2 + buf[1]); state = 1;               // 变长：按 NMETHODS 跳过 methods
      }
      if (state === 1) {
        if (buf.length < 4) return;
        // #[v5-2] SOCKS5 请求：VER CMD RSV ATYP ...。本端只实现 CONNECT(1)。
        // UDP ASSOCIATE(3) / BIND(2) 以前不分 CMD，一律按 TCP CONNECT 去拨号并回成功 ——
        // 客户端以为拿到了 UDP 中继，实际收到的是 TCP 字节流。这里按 RFC 1928 回 REP=7
        // （Command not supported）后关掉，不静默接管。
        if (buf[1] !== 1) {
          localSock.off('data', onData);
          V(`SOCKS5 CMD=${buf[1]} 不支持（只支持 CONNECT）`);
          try { localSock.end(Buffer.from([5, 7, 0, 1, 0, 0, 0, 0, 0, 0])); } catch { /* ignore */ }
          return;
        }
        const atyp = buf[3];
        let host, need;
        if (atyp === 1) { need = 4 + 4 + 2; if (buf.length < need) return; host = [...buf.subarray(4, 8)].join('.'); }
        else if (atyp === 4) {
          need = 4 + 16 + 2; if (buf.length < need) return;
          host = buf.subarray(4, 20).toString('hex').match(/.{4}/g).join(':');
        } else if (atyp === 3) {
          const l = buf[4]; need = 4 + 1 + l + 2; if (buf.length < need) return;
          host = buf.subarray(5, 5 + l).toString('latin1');
        } else return localSock.destroy();
        const port = buf.readUInt16BE(need - 2);
        buf = buf.subarray(need); state = 2;
        localSock.off('data', onData);
        // 拨号期间（DNS/TLS/init 往返）本地应用可能已经写来字节：先收着，别丢
        const spool = (d) => { buf = Buffer.concat([buf, d]); };
        localSock.on('data', spool);

        let tun;
        try { tun = await openTunnel({ ...cfg, target: { host, port } }); }
        catch (e) { V('tunnel failed: ' + e.message); try { localSock.end(Buffer.from([5, 5, 0, 1, 0, 0, 0, 0, 0, 0])); } catch { /* ignore */ } return; }
        localSock.off('data', spool);
        localSock.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
        if (cfg.verbose) V(`CONNECT ${host}:${port}`);
        tun.on('data', (d) => {
          let ok = true;
          try { ok = localSock.write(d); } catch { tun.destroy(); return; }
          // #[BP] 本地应用读得慢：停读隧道，等本地 socket drain 再继续
          if (!ok) { tun.pause(); localSock.once('drain', () => tun.resume()); }
        });
        tun.on('close', () => { try { localSock.end(); } catch { /* ignore */ } });
        localSock.on('data', (d) => {
          // #[BP] 隧道（WS 帧）写不动：停读本地应用，等隧道 drain 再继续
          if (!tun.write(d) && !tun.dead) { localSock.pause(); tun.once('drain', () => localSock.resume()); }
        });
        localSock.on('close', () => tun.destroy());
        localSock.on('error', () => tun.destroy());
        if (buf.length) {                      // CONNECT 头同段还带着首包：不能丢
          if (!tun.write(buf) && !tun.dead) { localSock.pause(); tun.once('drain', () => localSock.resume()); }
        }
        return;
      }
    } catch { localSock.destroy(); }
  };
  localSock.on('data', onData);
  localSock.on('error', () => { /* ignore */ });
}

/* ------------------------------------------------------------ 固定转发模式 */

function forwarder(localSock, cfg) {
  openTunnel(cfg)
    .then((tun) => {
      tun.on('data', (d) => {
        let ok = true;
        try { ok = localSock.write(d); } catch { tun.destroy(); return; }
        // #[BP] 本地读得慢：停读隧道，drain 后继续
        if (!ok) { tun.pause(); localSock.once('drain', () => tun.resume()); }
      });
      tun.on('close', () => { try { localSock.end(); } catch { /* ignore */ } });
      localSock.on('data', (d) => {
        // #[BP] 隧道写不动：停读本地，隧道 drain 后继续
        if (!tun.write(d) && !tun.dead) { localSock.pause(); tun.once('drain', () => localSock.resume()); }
      });
      localSock.on('close', () => tun.destroy());
      localSock.on('error', () => tun.destroy());
    })
    .catch((e) => { V('tunnel failed: ' + e.message); localSock.destroy(); });
}

/* ---------------------------------------------------------------- 启动 */

function main() {
  const o = parseArgs(process.argv);
  if (!o.server || (!o.key && !o.idHex)) {
    console.error('用法: node relay-client.js --server ws://host:port --path /xxx.js --key <RELAY_KEY> [--listen 127.0.0.1:1080 | --target host:port]');
    process.exit(2);
  }
  if (!o.path) o.path = new URL(o.server).pathname;
  const [lh, lp] = o.listen.split(':');
  const srv = net.createServer((s) => {
    if (o.target) { const i = o.target.lastIndexOf(':'); forwarder(s, { ...o, target: { host: o.target.slice(0, i), port: Number(o.target.slice(i + 1)) } }); }
    else socks5(s, o);
  });
  srv.listen(Number(lp), lh, () => {
    V(`listening ${lh}:${lp}  ->  ${o.server}${o.path}${o.v1 ? '  (v1 wire)' : ''}`);
    if (!o.target) V(`测试: curl -x socks5h://${lh}:${lp} https://ifconfig.me`);
    else V(`测试: curl http://${lh}:${lp}/`);
  });
  srv.on('error', (e) => { V('listen error: ' + e.message); process.exit(1); });
}

if (process.argv[1] && import.meta.url === (await import('node:url')).pathToFileURL(process.argv[1]).href) main();
