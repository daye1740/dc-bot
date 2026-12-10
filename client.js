#!/usr/bin/env node
// local client - zero dependencies. see DEPLOY.md

import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

function parseArgs(argv) {
  
  const o = { listen: '127.0.0.1:1080', v1: false, insecure: false, verbose: false, pad: 512, ua: '' };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const k = a.slice(2);
    if (k === 'v1') o.v1 = true;
    else if (k === 'insecure') o.insecure = true;
    else if (k === 'verbose') o.verbose = true;
    else o[k] = argv[++i];
  }
  
  o.pad = Number(o.pad);
  if (!Number.isInteger(o.pad) || o.pad < 128 || o.pad > 65536) o.pad = 0;
  return o;
}

const V = (m) => { console.error('[client]', m); };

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

const randChunk = (q) => Math.min(65535, q * 4 + Math.floor(Math.random() * (q * 12 + 1)));
const encUnit = (data, q) => {
  const need = 2 + data.length;
  const total = Math.ceil(need / q) * q;
  const out = Buffer.alloc(total);
  out.writeUInt16BE(data.length, 0);
  data.copy(out, 2);
  if (total > need) crypto.randomBytes(total - need).copy(out, need);
  return out;
};
const decUnit = (buf) => {
  if (buf.length < 2) return null;
  const n = buf.readUInt16BE(0);
  if (n > buf.length - 2) return null;
  return buf.subarray(2, 2 + n);
};

class Tunnel extends EventEmitter {
  constructor(sock, opts) {
    super();
    this.sock = sock;
    this.opts = opts;
    this.buf = Buffer.alloc(0);
    this.frag = Buffer.alloc(0);
    this.pending = [];
    this.backlog = [];
    this.dead = false;
    this.ready = false;      
    this.padQ = 0;           
    this._initCb = null;     
    this.paused = false;
    sock.on('data', (c) => this._onData(c));
    sock.on('drain', () => this.emit('drain'));
    sock.on('close', () => this._die());
    sock.on('error', () => this._die());
  }
  
  _waitInit(cb) { this._initCb = cb; }
  
  on(ev, fn) {
    const r = super.on(ev, fn);
    if (ev === 'data' && this.pending.length) {
      const p = this.pending; this.pending = [];
      queueMicrotask(() => { for (const d of p) this._emitData(d); });
    }
    return r;
  }
  _emitData(d) {
    if (this.paused && this.listenerCount('data')) { this.backlog.push(d); return; }
    this.emit('data', d);
  }
  _die() { if (!this.dead) { this.dead = true; this.emit('close'); try { this.sock.destroy(); } catch {  } } }
  write(data) {
    if (this.dead || !data || !data.length) return true;
    try { return this._write(data); } catch { this._die(); return true; }
  }

  // 背压：暂停/恢复远端读端（已解析但未交给对端的数据留在 backlog，不丢）
  pause() { this.paused = true; try { this.sock.pause(); } catch {  } }
  resume() {
    if (!this.paused) return;
    this.paused = false;
    try { this.sock.resume(); } catch {  }
    if (this.backlog && this.backlog.length) {
      const b = this.backlog; this.backlog = [];
      for (const d of b) this._emitData(d);
    }
  }

  _write(data) {
    if (this.padQ <= 0) return this.sock.write(maskFrame(0x2, data));
    let ok = true;
    for (let off = 0; off < data.length;) {
      const n = Math.min(data.length - off, randChunk(this.padQ));
      if (!this.sock.write(maskFrame(0x2, encUnit(data.subarray(off, off + n), this.padQ)))) ok = false;
      off += n;
    }
    return ok;
  }
  end() { if (!this.dead) { try { this.sock.write(maskFrame(0x8, Buffer.from([0x03, 0xe8]))); } catch {  } } }
  destroy() { this._die(); }
  _onData(chunk) {
    if (this.dead) return;
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      const f = readFrame(this.buf);
      if (!f) break;
      if (f.err) return this._die();
      this.buf = f.rest;
      if (f.op === 0x8) return this._die();
      if (f.op === 0x9) { try { this.sock.write(maskFrame(0xa, f.payload)); } catch {  } continue; }
      if (f.op === 0xa) continue;
      if (f.op === 0x1) {                              
        let m = null;
        try { m = JSON.parse(f.payload.toString('utf8')); } catch { m = null; }
        if (!this.ready) {                             
          if (m && m.type === 'connection_ack') {

            if (m.payload && Number.isInteger(m.payload.pad) && m.payload.pad >= 128 && m.payload.pad <= 65536) {
              this.padQ = m.payload.pad;
            }
            this.ready = true;
            if (this.opts.verbose) V('ack: ' + f.payload.toString('utf8').slice(0, 48));
            queueMicrotask(() => this.emit('ready'));
          }
          if (this._initCb && m && (m.type === 'connection_ack' || m.type === 'connection_error')) {
            const cb = this._initCb; this._initCb = null; cb(m);
          }
          continue;
        }
        if (m && m.type === 'ping') {                  
          try { this.sock.write(maskFrame(0x1, Buffer.from('{"type":"pong"}'))); } catch {  }
          continue;
        }
        if (m && m.type === 'pong') continue;
        if (m && m.type === 'connection_error') return this._die();
        continue;                                     
      }
      if (f.op !== 0x2 && f.op !== 0x0) return this._die();
      let data;
      if (!f.fin || this.frag.length) {
        this.frag = Buffer.concat([this.frag, f.payload]);
        if (!f.fin) continue;
        data = this.frag; this.frag = Buffer.alloc(0);
      } else data = f.payload;
      if (this.padQ > 0) {                            
        data = decUnit(data);
        if (!data) return this._die();
      }
      if (!this.ready) {
        if (this.opts.v1) {                            
          this.ready = true;
          if (this.opts.verbose) V('ack: ' + JSON.stringify(data.toString('utf8', 0, Math.min(48, data.length))));
          queueMicrotask(() => this.emit('ready'));
          continue;
        }
        continue;                                      
      }
      if (this.listenerCount('data')) this._emitData(data);
      else this.pending.push(data);
    }
  }
}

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
      
      req += `Sec-WebSocket-Protocol: ${head.toString('base64')}\r\n`;
      req = req.replace(`GET ${path} `, `GET ${path}${path.includes('?') ? '&' : '?'}ed=1 `);
    } else {

      // 不再声明 permessage-deflate：两端都没实现 RSV1 解压，留着会在支持压缩的 CDN/反代上断流
      req += (o.ua ? `User-Agent: ${o.ua}\r\n` : '') +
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
        const alt = buf.subarray(0, i).toString('latin1');
        const rest = buf.subarray(i + 4);
        sock.off('data', onData);
        if (!/^HTTP\/1\.1 101/.test(alt)) return finish(reject, new Error('handshake rejected: ' + alt.split('\r\n')[0]));
        if (!/sec-websocket-accept:\s*([^\r\n]+)/i.test(alt) ||
            RegExp.$1.trim() !== acceptKey(key)) return finish(reject, new Error('bad accept key'));
        const t = new Tunnel(sock, o);
        if (o.v1) {                                     
          if (rest.length) sock.emit('data', rest);
          return finish(resolve, t);
        }

        
        t._waitInit((m) => {
          if (!m || m.type !== 'connection_ack') {
            t.destroy();
            return finish(reject, new Error('server refused: ' + JSON.stringify(m && m.payload)));
          }
          finish(resolve, t);
        });
        try {
          sock.write(maskFrame(0x1, Buffer.from(JSON.stringify({
            type: 'connection_init',

            payload: o.pad > 0 && !o.v1
              ? { id: id.toString('hex'), target: { host: o.target.host, port: o.target.port }, pad: o.pad }
              : { id: id.toString('hex'), target: { host: o.target.host, port: o.target.port } },
          }))));
        } catch { t.destroy(); finish(reject, new Error('init write failed')); }
        if (rest.length) sock.emit('data', rest);
      };
      sock.on('data', onData);
    };

    const sock = secure
      ? tls.connect({ host, port, servername: host, rejectUnauthorized: !o.insecure }, onConn)
      : net.connect({ host, port }, onConn);
    sock.setNoDelay(true);
    // 连接超时定时器存起来：握手成功 / reject / error 时都要清掉
    let connTimer = null;
    const finish = (fn, v) => { if (connTimer) { clearTimeout(connTimer); connTimer = null; } fn(v); };
    sock.on('error', (e) => finish(reject, e));
    connTimer = setTimeout(() => { try { sock.destroy(); } catch {  } finish(reject, new Error('connect timeout')); }, 15000);
    connTimer.unref?.();
    sock.on('close', () => { if (connTimer) { clearTimeout(connTimer); connTimer = null; } });
  });
}

// 双向背压：localSock 写不动就暂停 tun 读端，tun 写不动就暂停 localSock 读端；drain 后恢复
function pipeBoth(localSock, tun) {
  let localBlocked = false;   // localSock 已过 HWM → 停住 tun
  let tunBlocked = false;     // tun 已过 HWM → 停住 localSock
  tun.on('data', (d) => {
    let ok = true;
    try { ok = localSock.write(d); } catch { tun.destroy(); return; }
    if (ok === false && !localBlocked) { localBlocked = true; tun.pause(); }
  });
  tun.on('drain', () => { if (tunBlocked) { tunBlocked = false; try { localSock.resume(); } catch {  } } });
  localSock.on('drain', () => { if (localBlocked) { localBlocked = false; tun.resume(); } });
  localSock.on('data', (d) => {
    const ok = tun.write(d);
    if (ok === false && !tunBlocked) { tunBlocked = true; localSock.pause(); }
  });
  tun.on('close', () => { try { localSock.end(); } catch {  } });
  localSock.on('close', () => tun.destroy());
  localSock.on('error', () => tun.destroy());
}

function socks5(localSock, cfg) {
  let state = 0;
  let buf = Buffer.alloc(0);
  const onData = async (c) => {
    buf = Buffer.concat([buf, c]);
    try {
      if (state === 0) {

        

        if (buf.length < 2) return;
        if (buf[0] !== 5) return localSock.destroy();
        const nm = buf[1];
        if (nm < 1) return localSock.destroy();
        if (buf.length < 2 + nm) return;                         
        const methods = buf.subarray(2, 2 + nm);
        buf = buf.subarray(2 + nm);
        if (!methods.includes(0x00)) { try { localSock.end(Buffer.from([5, 0xff])); } catch {  } return; }
        localSock.write(Buffer.from([5, 0]));                    
        state = 1;
      }
      if (state === 1) {
        if (buf.length < 4) return;
        if (buf[0] !== 5) return localSock.destroy();
        if (buf[1] !== 1) {                                      
          try { localSock.end(Buffer.from([5, 7, 0, 1, 0, 0, 0, 0, 0, 0])); } catch {  }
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

        let tun;
        try { tun = await openTunnel({ ...cfg, target: { host, port } }); }
        catch (e) {

          
          const msg = e && e.message ? e.message : '';
          const code = /Unauthorized/i.test(msg) ? 0x02
            : /Service unavailable/i.test(msg) ? 0x04
            : /timeout/i.test(msg) ? 0x06
            : 0x05;
          V(`CONNECT ${host}:${port} refused (0x0${code}): ${msg}`);
          try { localSock.end(Buffer.from([5, code, 0, 1, 0, 0, 0, 0, 0, 0])); } catch {  }
          return;
        }
        localSock.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
        if (cfg.verbose) V(`CONNECT ${host}:${port}`);
        pipeBoth(localSock, tun);
        return;
      }
    } catch { localSock.destroy(); }
  };
  localSock.on('data', onData);
  localSock.on('error', () => {  });
}

function forwarder(localSock, cfg) {
  openTunnel(cfg)
    .then((tun) => { pipeBoth(localSock, tun); })
    .catch((e) => { V('tunnel failed: ' + e.message); localSock.destroy(); });
}

function main() {
  const o = parseArgs(process.argv);
  if (!o.server || (!o.key && !o.idHex)) {
    console.error('usage: node client.js --server ws://host:port --path /xxx.js --key <SECRET> [--listen 127.0.0.1:1080 | --target host:port]');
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
    if (!o.target) V(`test: curl -x socks5h://${lh}:${lp} https://example.com`);
    else V(`test: curl http://${lh}:${lp}/`);
  });
  srv.on('error', (e) => { V('listen error: ' + e.message); process.exit(1); });
}

if (process.argv[1] && import.meta.url === (await import('node:url')).pathToFileURL(process.argv[1]).href) main();
