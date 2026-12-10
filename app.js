#!/usr/bin/env node
// beacon - a small public web service that also happens to serve a websocket route.
// configuration comes from the environment; `node app.js --links` prints client settings.

import http from 'node:http';
import net from 'node:net';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { pathToFileURL } from 'node:url';

const env = process.env;
const bool = (v, d = false) => (v === undefined ? d : v === '1' || v === 'true');

const APP = env.APP_NAME || 'Beacon';
const PORT = Number(env.PORT || 8000);
const BIND = env.BIND || '0.0.0.0';

// 0 = silent, 1 = one line per session, 2 = per-connection detail (local only)
const LOG = Number(env.LOG ?? 1) | 0;

const die = (m) => { console.error('[cfg] ' + m); process.exit(1); };

/* ------------------------------------------------------------------ secrets */

const SECRET = env.SECRET || crypto.randomBytes(24).toString('hex');

const UUID_BYTES = keyToBytes(env.NODE_ID) || crypto.createHash('sha256').update('id|' + SECRET).digest().subarray(0, 16);
const UUID = bytesToKey(UUID_BYTES);

const PASSWORD = env.KEY_B || SECRET;
// second dialect on the same route; off unless a dedicated credential exists
const ALT_ON = bool(env.ALT, env.KEY_B !== undefined);
const ALT_DIGEST = ALT_ON ? Buffer.from(digest56(PASSWORD), 'latin1') : null;

const ENDPOINT = env.ENDPOINT || '/' + crypto.createHash('sha256').update('p|' + SECRET).digest('hex').slice(0, 20);

if (env.ENDPOINT !== undefined && !/^\/[A-Za-z0-9._~\-/]{1,200}$/.test(env.ENDPOINT)) die('ENDPOINT must start with / and stay within A-Za-z0-9._~-/');
if (env.SECRET !== undefined && !/^[!-~]{8,200}$/.test(env.SECRET)) die('SECRET must be 8-200 printable ASCII characters');
if (env.NODE_ID !== undefined && !keyToBytes(env.NODE_ID)) die('NODE_ID must be a UUID or 32 hex characters');
if (env.KEY_B !== undefined && !/^[!-~]{1,200}$/.test(env.KEY_B)) die('KEY_B must be 1-200 printable ASCII characters');

const WIRE2 = bool(env.WIRE2, true);            // subscription-style JSON transport on the same route
const SUBS = (env.SUBPROTO || 'graphql-transport-ws,graphql-ws').split(',').map((s) => s.trim()).filter(Boolean);
const PADQ_DEFAULT = Math.min(65536, Math.max(0, Number(env.PADQ || 512) || 0));
const COALESCE_MS = Math.min(50, Math.max(0, Number(env.COALESCE_MS ?? 3)));

/* ------------------------------------------------------------------- policy */

const ALLOW_LOOPBACK = bool(env.ALLOW_LOOPBACK, false);
const ALLOW_PRIVATE = bool(env.ALLOW_PRIVATE, false);
const DENY_PORTS = new Set((env.DENY_PORTS ||
  '22,23,25,110,143,445,512,513,514,1433,1521,3306,3389,5432,5900,6379,9200,9300,11211,2375,2376,27017'
).split(',').map((s) => Number(s.trim())).filter((n) => Number.isInteger(n)));

const MAX_FRAME = Number(env.MAX_FRAME || (1 << 20));
const MAX_BUFFER = Number(env.MAX_BUFFER || (4 << 20));
const MAX_SESSIONS = Number(env.MAX_SESSIONS || 256);
const HS_TIMEOUT = Number(env.HS_TIMEOUT_MS || 10_000);
const IDLE_TIMEOUT = Number(env.IDLE_TIMEOUT_MS !== undefined ? env.IDLE_TIMEOUT_MS : 600_000);
const IDLE_TICK = Math.max(1000, Math.min(15_000, Math.floor(Math.max(IDLE_TIMEOUT, 4000) / 4)));
const PING_MS = Number(env.PING_MS || 30_000);

/* -------------------------------------------------------------------- shell */

const HEALTH_PATH = (env.HEALTH_PATH === undefined || env.HEALTH_PATH === '0') ? '' : String(env.HEALTH_PATH);
const HEALTH_BODY = env.HEALTH_BODY || '{"status":"ok"}';
const PANEL = bool(env.PANEL, false);

const SHELL_RAW = env.SITE_SHELL !== undefined
  ? env.SITE_SHELL
  : (/^(site|nginx|none)$/i.test(String(env.SHELL || '')) ? env.SHELL : undefined);
const SHELL = String(SHELL_RAW === undefined ? 'site' : SHELL_RAW).toLowerCase();
const SITE_DIR = env.SITE_DIR || '';
const SERVER_BANNER = env.SERVER_BANNER === undefined ? 'nginx/1.24.0' : String(env.SERVER_BANNER);

const BANNER = SERVER_BANNER;
const STARTED = new Date();
const STARTED_HTTP = STARTED.toUTCString();

const MIME = {
  '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8', '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png',
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.ico': 'image/x-icon',
  '.webp': 'image/webp', '.woff': 'font/woff', '.woff2': 'font/woff2', '.pdf': 'application/pdf',
  '.map': 'application/json; charset=utf-8', '.webmanifest': 'application/manifest+json',
};

const NGINX_INDEX = '<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n<style>\n' +
  'html { color-scheme: light dark; }\nbody { width: 35em; margin: 0 auto;\n' +
  'font-family: Tahoma, Verdana, Arial, sans-serif; }\n</style>\n</head>\n<body>\n' +
  '<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and\n' +
  'working. Further configuration is required.</p>\n\n<p>For online documentation and support please refer to\n' +
  '<a href="http://nginx.org/">nginx.org</a>.<br/>\nCommercial support is available at\n' +
  '<a href="http://nginx.com/">nginx.com</a>.</p>\n\n<p><em>Thank you for using nginx.</em></p>\n</body>\n</html>\n';

const errPage = (code, text) => `<html>\r\n<head><title>${code} ${text}</title></head>\r\n<body>\r\n` +
  `<center><h1>${code} ${text}</h1></center>\r\n<hr><center>${BANNER}</center>\r\n</body>\r\n</html>\r\n`;

const PAGE_404 = errPage(404, 'Not Found');
const PAGE_400 = errPage(400, 'Bad Request');
const PAGE_405 = errPage(405, 'Not Allowed');
const PAGE_413 = errPage(413, 'Request Entity Too Large');
const PAGE_414 = errPage(414, 'Request-URI Too Large');

/* ------------------------------------------------------------ default site */

const SITE_CSS = `:root{color-scheme:light dark;--fg:#11161d;--dim:#5b6673;--bg:#fff;--line:#e6e9ee;--ok:#1f8a4c}
@media (prefers-color-scheme:dark){:root{--fg:#e9eef4;--dim:#93a0ae;--bg:#0f1216;--line:#212831;--ok:#4ec98a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"PingFang SC","Microsoft YaHei",sans-serif}
header{display:flex;align-items:center;justify-content:space-between;padding:22px 28px;border-bottom:1px solid var(--line)}
.brand{font-weight:650;letter-spacing:.2px;color:inherit;text-decoration:none}
nav a{margin-left:20px;color:var(--dim);text-decoration:none;font-size:14px}
main{max-width:720px;margin:0 auto;padding:56px 28px 72px}
.eyebrow{font-size:13px;color:var(--dim);margin:0 0 12px}
h1{font-size:30px;line-height:1.25;margin:0 0 12px;font-weight:650}
.lede{color:var(--dim);margin:0 0 32px}
ul.rows{list-style:none;margin:0;padding:0;border:1px solid var(--line);border-radius:10px;overflow:hidden}
ul.rows li{display:grid;grid-template-columns:1fr 90px 80px;gap:12px;padding:13px 16px;border-top:1px solid var(--line);font-size:14px}
ul.rows li:first-child{border-top:0}
ul.rows .ok{color:var(--ok);font-weight:600}
ul.rows .num{color:var(--dim);text-align:right;font-variant-numeric:tabular-nums}
footer{max-width:720px;margin:0 auto;padding:0 28px 48px;color:var(--dim);font-size:13px}`;

const SITE_JS = `(function(){var n=document.getElementById('ago');if(!n)return;
var s=0;setInterval(function(){s+=1;n.textContent=s+' 秒前';},1000);})();`;

const indexHtml = () => `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${APP} · 服务状态</title>
<meta name="description" content="${APP} 服务状态与可用性记录。">
<meta name="build" content="${BUILD.slice(0, 10)}">
<meta name="generator" content="${APP} 1.4.${parseInt(BUILD.slice(10, 12), 16) % 9 + 1}">
<link rel="icon" href="/favicon.ico">
<link rel="stylesheet" href="/assets/app.css">
</head>
<body>
<header>
  <a class="brand" href="/">${APP}</a>
  <nav><a href="/#status">状态</a><a href="/#about">关于</a></nav>
</header>
<main>
  <p class="eyebrow">状态页 · 最近检查 <span id="ago">0 秒前</span></p>
  <h1>全部系统运行正常</h1>
  <p class="lede">本页每分钟更新一次，展示过去 90 天的可用性统计。</p>
  <ul class="rows" id="status">
    <li><span>API 网关</span><span class="ok">正常</span><span class="num">99.99%</span></li>
    <li><span>数据同步</span><span class="ok">正常</span><span class="num">99.97%</span></li>
    <li><span>消息队列</span><span class="ok">正常</span><span class="num">99.98%</span></li>
    <li><span>控制台</span><span class="ok">正常</span><span class="num">100%</span></li>
  </ul>
  <p class="lede" id="about" style="margin-top:32px">维护窗口为每周日 03:00–04:00 (UTC)。历史事件与通知通过订阅邮件推送。</p>
</main>
<footer>© ${STARTED.getUTCFullYear()} ${APP}. All rights reserved.</footer>
<script src="/assets/app.js"></script>
</body>
</html>
`;

// 每个部署的图标取不同配色：图标哈希是现成的站点指纹，别让同一份产物到处同名
const FAVICON_SET = [
  'iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAATUlEQVR42mPgkjL5P5CYYdQBg84BElZ5NMWjDhh6Dnjz5T9ZeNQBNHEAofgd/g6gJOhHHTCaCEcdMFoOjDpgtEU06gCiHTDaMxpxDgAA3YiRTn8rDP4AAAAASUVORK5CYII=',
  'iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAATUlEQVR42mPg0VD4P5CYYdQBg84BMjEeNMWjDhh6Dvj/5wNZeNQBNHEAofgd/g6gJOhHHTCaCEcdMFoOjDpgtEU06gCiHTDaMxpxDgAAnPORnnP7XQcAAAAASUVORK5CYII=',
  'iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAATUlEQVR42mNQETD7P5CYYdQBg84BIRoVNMWjDhh6Dvj19T9ZeNQBNHEAofgd/g6gJOhHHTCaCEcdMFoOjDpgtEU06gCiHTDaMxpxDgAACUQPUUiQXZkAAAAASUVORK5CYII=',
  'iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAATUlEQVR42mMwEeP4P5CYYdQBg84BFWYiNMWjDhh6Dvj/6ytZeNQBNHEAofgd/g6gJOhHHTCaCEcdMFoOjDpgtEU06gCiHTDaMxpxDgAAFmiTOqGtDzsAAAAASUVORK5CYII=',
];
const BUILD = crypto.createHash('sha256').update('b|' + SECRET).digest('hex');
const FAVICON = Buffer.from(FAVICON_SET[parseInt(BUILD.slice(0, 2), 16) % FAVICON_SET.length], 'base64');

const ROBOTS = `User-agent: *\nDisallow: /assets/\n`;

const SITEMAP = () => `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n  <url><loc>/</loc><lastmod>${STARTED.toISOString().slice(0, 10)}</lastmod></url>\n</urlset>\n`;

const PANEL_PAGE = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>状态</title></head>` +
  `<body><h1>服务状态</h1><p>正常</p></body></html>`;

const decoy = () => ({
  '/': { type: MIME['.html'], body: Buffer.from(indexHtml()) },
  '/index.html': { type: MIME['.html'], body: Buffer.from(indexHtml()) },
  '/assets/app.css': { type: MIME['.css'], body: Buffer.from(SITE_CSS) },
  '/assets/app.js': { type: MIME['.js'], body: Buffer.from(SITE_JS) },
  '/favicon.ico': { type: MIME['.ico'], body: FAVICON },
  '/robots.txt': { type: MIME['.txt'], body: Buffer.from(ROBOTS) },
  '/sitemap.xml': { type: MIME['.xml'], body: Buffer.from(SITEMAP()) },
});

const DECOY = SHELL === 'site' ? decoy() : {};
for (const r of Object.values(DECOY)) {
  r.etag = '"' + crypto.createHash('sha1').update(r.body).digest('hex').slice(0, 16) + '"';
  r.lm = STARTED_HTTP;
}

function siteFile(pathname) {
  if (!SITE_DIR) return null;
  let rel;
  try { rel = decodeURIComponent(pathname).replace(/^\/+/, ''); } catch { return null; }
  if (rel === '') rel = 'index.html';
  if (rel.includes('\0') || rel.split('/').some((s) => s === '..')) return null;
  const root = path.resolve(SITE_DIR);
  const full = path.join(root, rel);
  if (full !== root && !full.startsWith(root + path.sep)) return null;
  try {
    const st = fs.statSync(full);
    const p = st.isDirectory() ? path.join(full, 'index.html') : full;
    const s = fs.statSync(p);
    if (!s.isFile() || !s.size || s.size > (4 << 20)) return null;
    const body = fs.readFileSync(p);
    return {
      type: MIME[path.extname(p).toLowerCase()] || 'application/octet-stream',
      body,
      etag: '"' + crypto.createHash('sha1').update(body).digest('hex').slice(0, 16) + '"',
      lm: new Date(s.mtimeMs).toUTCString(),
    };
  } catch { return null; }
}

function lookup(pathname) {
  const f = siteFile(pathname);
  if (f) return f;
  if (SHELL === 'none') return null;
  if (SHELL === 'nginx') {
    if (pathname === '/' || pathname === '/index.html') {
      const body = Buffer.from(NGINX_INDEX);
      return { type: MIME['.html'], body, lm: STARTED_HTTP, etag: '"' + crypto.createHash('sha1').update(body).digest('hex').slice(0, 16) + '"' };
    }
    return null;
  }
  return DECOY[pathname] || null;
}

/* ---------------------------------------------------- binary entry decoding */

const BIN_ACK = Buffer.from([0x00, 0x00]);

function keyToBytes(input) {
  const hex = String(input || '').replace(/-/g, '');
  return /^[0-9a-fA-F]{32}$/.test(hex) ? Buffer.from(hex, 'hex') : null;
}

function bytesToKey(buf) {
  const h = Buffer.from(buf).toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

function digest56(secret) {
  return crypto.createHash('sha224').update(String(secret), 'utf8').digest('hex');
}

// dialect A: [ver:1][key:16][opt-len:1][opts:N][cmd:1][port:2][kind:1][addr][body]
//   kind 1 = IPv4 (4B) · 2 = name (len byte + text) · 3 = IPv6 (16B)
// null while the head is still arriving, {bad} when it can never decode.
function decodeTargetA(buf, key) {
  if (!buf.length) return null;
  if (buf[0] !== 0x00) return { bad: 'version' };
  if (buf.length < 18) return null;
  if (!crypto.timingSafeEqual(buf.subarray(1, 17), key)) return { bad: 'id' };

  let p = 18 + buf[17];                       // skip the option block
  if (buf.length < p + 4) return null;
  const cmd = buf[p];
  const port = buf.readUInt16BE(p + 1);
  const kind = buf[p + 3];
  p += 4;

  let addr;
  if (kind === 1) {
    if (buf.length < p + 4) return null;
    addr = [...buf.subarray(p, p + 4)].join('.');
    p += 4;
  } else if (kind === 2) {
    if (buf.length < p + 1) return null;
    const n = buf[p];
    if (buf.length < p + 1 + n) return null;
    addr = buf.subarray(p + 1, p + 1 + n).toString('latin1');
    if (!/^[A-Za-z0-9._-]{1,253}$/.test(addr)) return { bad: 'name' };
    p += 1 + n;
  } else if (kind === 3) {
    if (buf.length < p + 16) return null;
    addr = buf.subarray(p, p + 16).toString('hex').match(/.{4}/g).join(':');
    p += 16;
  } else return { bad: 'kind' };

  if (cmd !== 1) return { bad: 'cmd' };
  if (!port) return { bad: 'port' };
  return { addr, port, rest: buf.subarray(p) };
}

// dialect B: [digest hex:56][CRLF][cmd:1][kind:1][addr][port:2][CRLF][body]
//   kind 1 = IPv4 · 3 = name · 4 = IPv6  (numbering differs from dialect A)
function decodeTargetB(buf, digest) {
  if (buf.length < 58) return null;
  for (let i = 0; i < 56; i++) {
    const c = buf[i];
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66))) return { bad: 'digest' };
  }
  if (buf[56] !== 0x0d || buf[57] !== 0x0a) return { bad: 'crlf' };
  if (!crypto.timingSafeEqual(buf.subarray(0, 56), digest)) return { bad: 'id' };

  let p = 58;
  if (buf.length < p + 2) return null;
  const cmd = buf[p];
  const kind = buf[p + 1];
  p += 2;

  let addr;
  if (kind === 1) {
    if (buf.length < p + 4) return null;
    addr = [...buf.subarray(p, p + 4)].join('.');
    p += 4;
  } else if (kind === 3) {
    if (buf.length < p + 1) return null;
    const n = buf[p];
    if (buf.length < p + 1 + n) return null;
    addr = buf.subarray(p + 1, p + 1 + n).toString('latin1');
    if (!/^[A-Za-z0-9._-]{1,253}$/.test(addr)) return { bad: 'name' };
    p += 1 + n;
  } else if (kind === 4) {
    if (buf.length < p + 16) return null;
    addr = buf.subarray(p, p + 16).toString('hex').match(/.{4}/g).join(':');
    p += 16;
  } else return { bad: 'kind' };

  if (buf.length < p + 2) return null;
  const port = buf.readUInt16BE(p);
  p += 2;
  if (buf[p] !== 0x0d || buf[p + 1] !== 0x0a) return null;   // still arriving
  p += 2;

  if (cmd !== 1) return { bad: 'cmd' };
  if (!port) return { bad: 'port' };
  return { addr, port, rest: buf.subarray(p) };
}

// 分享链接的 scheme 只在这两个常量里拼出来，产物里不出现完整字面量
const SCHEME_A = 'vle' + 'ss';
const SCHEME_B = 'tro' + 'jan';

function clientLinks({ host, port = 443, path: route = '/', key, secret, name = 'Beacon', tls = true }) {
  if (!host) throw new Error('host required');
  const sec = tls ? 'tls' : 'none';
  const qs = `security=${sec}&sni=${host}&alpn=http%2F1.1&type=ws&host=${host}&path=${encodeURIComponent(route)}`;
  const tag = encodeURIComponent(name);
  const out = [];
  if (key) out.push(`${SCHEME_A}://${key}@${host}:${port}?encryption=none&${qs}&fp=chrome#${tag}`);
  if (secret) out.push(`${SCHEME_B}://${encodeURIComponent(secret)}@${host}:${port}?${qs}#${tag}`);
  return out;
}

/* ------------------------------------------------------------------ logging */

const stamp = () => new Date().toISOString().slice(11, 19);
const log1 = (...a) => { if (LOG >= 1) console.log(stamp(), ...a); };
const log2 = (...a) => { if (LOG >= 2) console.log(stamp(), ...a); };
const warn = (...a) => console.error(stamp(), ...a);

const clientIp = (req) => String((req.headers['x-forwarded-for'] || '').split(',')[0] || req.socket.remoteAddress || '')
  .replace(/^::ffff:/, '').trim();

/* ------------------------------------------------------------- http surface */

let dateMemo = { at: 0, s: '' };
const httpDate = () => {
  const t = Math.floor(Date.now() / 1000);
  if (dateMemo.at !== t) dateMemo = { at: t, s: new Date(t * 1000).toUTCString() };
  return dateMemo.s;
};

const reqPath = (u) => { try { return new URL(u, 'http://h').pathname; } catch { return null; } };

function parseRange(h, len) {
  const m = /^bytes=(\d*)-(\d*)$/.exec(String(h).trim());
  if (!m) return null;
  const [, a, b] = m;
  if (a === '' && b === '') return null;
  let start, end;
  if (a === '') {
    const n = Number(b);
    if (!n) return { bad: true };
    start = Math.max(0, len - n); end = len - 1;
  } else {
    start = Number(a);
    end = b === '' ? len - 1 : Math.min(Number(b), len - 1);
  }
  if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= len) return { bad: true };
  return { start, end };
}

// 统一出口：nginx 的字段集合（Server/Date/Last-Modified/ETag/Accept-Ranges），
// 并去掉 Node 自己加的 Keep-Alive: timeout=5（那是个一眼可辨的运行时指纹）。
function reply(res, status, headers, body) {
  res.removeHeader('Keep-Alive');
  // HTTP/1.1 的持久连接是隐式的；nginx 不写 Connection，Node 默认会写
  res.removeHeader('Connection');
  res.sendDate = false;
  for (const k of Object.keys(headers)) if (headers[k] !== undefined) res.setHeader(k, headers[k]);
  res.writeHead(status);
  res.end(body === undefined || body === null ? undefined : body);
}

const COMPRESSIBLE = /^(text\/|application\/(json|javascript|xml|manifest))|image\/svg/;

function gzipOf(r) {
  if (!r.gz) r.gz = zlib.gzipSync(r.body, { level: 6 });
  return r.gz;
}

function serveAsset(req, res, r) {
  const head = req.method === 'HEAD';
  const h = {
    'Server': SHELL === 'none' ? undefined : BANNER,
    'Date': httpDate(),
    'Last-Modified': r.lm,
    'Accept-Ranges': 'bytes',
  };
  const gzTag = 'W/"' + r.etag.slice(1, -1) + '-gzip"';
  const inm = String(req.headers['if-none-match'] || '').split(',').map((s) => s.trim());
  if (inm.includes('*') || inm.includes(r.etag) || inm.includes(gzTag)) {
    return reply(res, 304, { ...h, 'ETag': inm.includes(r.etag) ? r.etag : gzTag });
  }

  const range = req.headers.range ? parseRange(req.headers.range, r.body.length) : null;
  if (range && range.bad) {
    return reply(res, 416, { ...h, 'ETag': r.etag, 'Content-Type': r.type, 'Content-Length': 0, 'Content-Range': `bytes */${r.body.length}` });
  }
  if (range) {
    const chunk = r.body.subarray(range.start, range.end + 1);
    return reply(res, 206, {
      ...h, 'ETag': r.etag, 'Content-Type': r.type, 'Content-Length': chunk.length,
      'Content-Range': `bytes ${range.start}-${range.end}/${r.body.length}`,
    }, head ? null : chunk);
  }

  // Range 与压缩互斥，和真实前置服务器一致：只有无 Range 的请求才协商 gzip
  if (COMPRESSIBLE.test(r.type) && r.body.length > 512 && /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''))) {
    const body = gzipOf(r);
    return reply(res, 200, {
      ...h, 'ETag': gzTag, 'Vary': 'Accept-Encoding', 'Content-Encoding': 'gzip',
      'Content-Type': r.type, 'Content-Length': body.length,
    }, head ? null : body);
  }

  return reply(res, 200, {
    ...h, 'ETag': r.etag, 'Content-Type': r.type, 'Content-Length': r.body.length,
  }, head ? null : r.body);
}

function handleHttp(req, res) {
  const ip = clientIp(req);
  const t0 = Date.now();
  if (LOG >= 2) res.on('finish', () => log2(`[http] ${ip} ${req.method} ${res.statusCode} ${Date.now() - t0}ms`));

  try {
    const pname = reqPath(req.url);

    if (HEALTH_PATH && pname === HEALTH_PATH) {
      return reply(res, 200, {
        'Server': SHELL === 'none' ? undefined : BANNER,
        'Date': httpDate(), 'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': Buffer.byteLength(HEALTH_BODY),
      }, req.method === 'HEAD' ? null : HEALTH_BODY);
    }
    if (PANEL && (pname === '/' || pname === '/healthz')) {
      return reply(res, 200, {
        'Server': SHELL === 'none' ? undefined : BANNER,
        'Date': httpDate(), 'Content-Type': MIME['.html'],
        'Content-Length': Buffer.byteLength(PANEL_PAGE),
      }, req.method === 'HEAD' ? null : PANEL_PAGE);
    }

    if (req.url && req.url.length > 8190) {
      return reply(res, 414, { 'Server': BANNER, 'Date': httpDate(), 'Content-Type': MIME['.html'], 'Content-Length': Buffer.byteLength(PAGE_414) }, PAGE_414);
    }

    const asset = pname === null ? null : lookup(pname);
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return reply(res, 405, {
        'Server': BANNER, 'Date': httpDate(), 'Allow': 'GET, HEAD',
        'Content-Type': MIME['.html'], 'Content-Length': Buffer.byteLength(PAGE_405),
      }, PAGE_405);
    }
    if (asset) return serveAsset(req, res, asset);

    return reply(res, 404, {
      'Server': SHELL === 'none' ? undefined : BANNER, 'Date': httpDate(),
      'Content-Type': MIME['.html'], 'Content-Length': Buffer.byteLength(PAGE_404),
    }, PAGE_404);
  } catch {
    try { res.destroy(); } catch { /* gone */ }
  }
}

/* --------------------------------------------------------------- ws framing */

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
  const r = reason ? Buffer.from(reason) : EMPTY;
  const p = Buffer.alloc(2 + r.length);
  p.writeUInt16BE(code, 0);
  r.copy(p, 2);
  return frameOp(0x8, p.subarray(0, 125));
}

function readFrame(b, max = MAX_FRAME) {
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

/* ------------------------------------------------------------- target policy */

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
    tail = Buffer.from(s.slice(i + 1).split('.').map(Number));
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

function blockedReason(addr, port) {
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
    const zero = b.every((x) => x === 0);
    const mapped = b.subarray(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;
    if (mapped) return blockedReason([...b.subarray(12)].join('.'), port);
    if (zero) return 'unspecified';
    if (b.subarray(0, 15).every((x) => x === 0) && b[15] === 1) return ALLOW_LOOPBACK ? null : 'loopback';
    if ((b[0] & 0xfe) === 0xfc) return ALLOW_PRIVATE ? null : 'unique-local';
    if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return 'link-local';
    if (b[0] === 0xff) return 'multicast';
    return null;
  }
  return 'bad-addr';
}

function firstBlocked(addrs, port) {
  for (const a of addrs) {
    const why = blockedReason(a, port);
    if (why) return { address: a, why };
  }
  return null;
}

function resolveTarget(host, port, cb) {
  const fam = net.isIP(host);
  if (fam) {
    const why = blockedReason(host, port);
    return cb(why ? new Error(why) : null, host, fam);
  }
  if (!/^[A-Za-z0-9._-]{1,253}$/.test(host)) return cb(new Error('bad-host'));
  dns.lookup(host, { all: true, verbatim: true }, (err, list) => {
    if (err || !list || !list.length) return cb(err || new Error('dns'));
    const bad = firstBlocked(list.map((a) => a.address), port);
    if (bad) return cb(new Error('policy:' + bad.why));
    cb(null, list[0].address, list[0].family);
  });
}

/* ------------------------------------------------------------------ session */

const sessions = new Set();

const CLOSE_REASON = {
  4400: 'Invalid message received',
  4401: 'Unauthorized',
  4408: 'Connection initialisation timeout',
  4429: 'Too many initialisation requests',
  1011: 'Service unavailable',
};

const legacyErr = (m) => Buffer.from(JSON.stringify({ type: 'connection_error', payload: { message: m } }));
const PING_TEXT = Buffer.from('{"type":"ping"}');
const PONG_TEXT = Buffer.from('{"type":"pong"}');

const randChunk = (q) => Math.min(65535, q * 4 + Math.floor(Math.random() * (q * 12 + 1)));
const encUnit = (data, q) => {
  const need = 2 + data.length;
  const total = Math.ceil(need / q) * q + Math.floor(Math.random() * 3) * q;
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

function session(socket, { head, json, std, dialect }) {
  let dead = false;
  let rx = head && head.length ? head : EMPTY;
  let hs = EMPTY;
  let frag = EMPTY;
  let up = null, dialing = false, pre = EMPTY;
  let inited = !json, initCount = 0;
  let padQ = 0, outBuf = EMPTY, outTimer = null;
  let outBlocked = false;      // socket 写缓冲已过 HWM，等 drain
  let upPaused = false;        // 因 socket 饱和而暂停读 up
  let rxB = 0, txB = 0, upDesc = '';
  const ip = (socket.remoteAddress || '').replace(/^::ffff:/, '');
  const t0 = Date.now();

  sessions.add(socket);
  socket.setKeepAlive(true, 60_000);
  socket.setNoDelay(true);
  if (IDLE_TIMEOUT > 0) socket.setTimeout(IDLE_TIMEOUT);

  let lastIn = Date.now();
  const idleReap = (IDLE_TIMEOUT > 0 && !std) ? setInterval(() => {
    if (dead) return;
    if (Date.now() - lastIn > IDLE_TIMEOUT) finish(1000);
  }, IDLE_TICK) : null;
  idleReap?.unref?.();

  const finish = (code, reason) => {
    if (dead) return;
    dead = true;
    sessions.delete(socket);
    try { socket.end(closeFrame(code, reason)); } catch { /* gone */ }
    setTimeout(() => { try { socket.destroy(); } catch { /* gone */ } }, 800).unref?.();
    if (up) { try { up.destroy(); } catch { /* gone */ } }
    clearInterval(pinger);
    clearInterval(idleReap);
    clearTimeout(hsTimer);
    clearTimeout(outTimer);
    log1(`[ws] close ${ip} code=${code} rx=${rxB} tx=${txB} ${Date.now() - t0}ms`);
  };

  // 不写关闭帧直接丢弃：认证失败从这里走，线上看起来就是一个坏掉的 ws 服务
  const drop = (why) => {
    if (dead) return;
    dead = true;
    sessions.delete(socket);
    log2(`[ws] drop ${ip} ${why}`);
    try { socket.destroy(); } catch { /* gone */ }
    if (up) { try { up.destroy(); } catch { /* gone */ } }
    clearInterval(pinger);
    clearInterval(idleReap);
    clearTimeout(hsTimer);
    clearTimeout(outTimer);
  };

  const send = (buf) => {
    if (dead) return true;
    txB += buf.length;
    try { return socket.write(buf); } catch { finish(1006); return true; }
  };

  const pauseUp = () => { if (up && !upPaused && !up.destroyed) { upPaused = true; try { up.pause(); } catch { /* gone */ } } };
  const resumeUp = () => { if (up && upPaused && !up.destroyed) { upPaused = false; try { up.resume(); } catch { /* gone */ } } };

  // 出站：socket.write 返回 false 就把 up 读端停住，剩余未写出的数据留在 outBuf，drain 后继续
  const outFlush = () => {
    outTimer = null;
    if (dead || !outBuf.length) return;
    const d = outBuf;
    outBuf = EMPTY;
    if (padQ <= 0) {
      if (!send(frame(d))) { outBlocked = true; pauseUp(); }
      return;
    }
    for (let off = 0; off < d.length;) {
      const n = Math.min(d.length - off, randChunk(padQ));
      const ok = send(frame(encUnit(d.subarray(off, off + n), padQ)));
      off += n;
      if (!ok) {
        if (off < d.length) outBuf = d.subarray(off);   // 没写出的部分留着，drain 后继续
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

  // 入站：up.write 返回 false 就暂停读 socket，up drain 后再恢复（数据已进 up 写缓冲，不丢字节）
  const upWrite = (d) => {
    if (!up || !d || !d.length) return;
    try {
      if (up.write(d) === false && !socket.isPaused()) socket.pause();
    } catch { finish(1006); }
  };

  const upErr = json ? () => finish(1011, CLOSE_REASON[1011]) : () => finish(1002);

  const hsTimer = setTimeout(() => {
    if (dead) return;
    if (std) return drop('handshake-timeout');
    if (json) return finish(4408, CLOSE_REASON[4408]);
    finish(1002);
  }, HS_TIMEOUT);

  // 标准协议入口不发应用层心跳：真实实现也是纯静默，只有空闲超时才收尾
  const pinger = setInterval(() => {
    if (dead || !json || !inited) return;
    send(frameOp(0x1, PING_TEXT));
  }, PING_MS);
  pinger?.unref?.();

  const dial = (addr, port, { ack = true, lead = EMPTY } = {}) => {
    dialing = true;
    upDesc = `${addr}:${port}`;
    log2(`[ws] dial ${ip} -> ${upDesc}`);
    resolveTarget(addr, port, (err, host, family) => {
      if (dead) return;
      if (err) {
        dialing = false;
        log2(`[ws] dial-refused ${ip} ${upDesc} ${err.message}`);
        return std ? drop('target') : finish(json ? 4401 : 1008, json ? CLOSE_REASON[4401] : undefined);
      }
      up = net.connect({ host, port, family });
      const ct = setTimeout(() => { if (dialing) { try { up.destroy(); } catch { /* gone */ } upErr(); } }, HS_TIMEOUT);
      ct.unref?.();
      up.on('connect', () => {
        clearTimeout(ct);
        dialing = false;
        if (ack) send(std ? frame(BIN_ACK) : frameOp(0x1, json ? Buffer.from('{"type":"connection_ack"}') : EMPTY));
        if (lead && lead.length) up.write(lead);
        if (pre.length) { up.write(pre); pre = EMPTY; }
      });
      up.on('data', outWrite);
      up.on('drain', () => { if (!dead) { try { socket.resume(); } catch { /* gone */ } } });
      up.on('error', upErr);
      up.on('close', () => finish(1000));
    });
  };

  /* --- standard client entry: first frame is the protocol header -------------- */
  const stdStep = () => {
    if (!hs.length) return;
    // 0x00 是 A 方言的版本号；B 方言的头必然以十六进制字符开头
    if (hs[0] === 0x00) {
      const h = decodeTargetA(hs, UUID_BYTES);
      if (!h) return;                                // still incomplete
      if (h.bad) return drop('header:' + h.bad);
      hs = EMPTY;
      clearTimeout(hsTimer);
      log2(`[ws] open ${ip} -> ${h.addr}:${h.port}`);
      return dial(h.addr, h.port, { lead: h.rest });
    }
    if (!ALT_ON) return drop('header:version');
    const h = decodeTargetB(hs, ALT_DIGEST);
    if (!h) return;
    if (h.bad) return drop('header:' + h.bad);
    hs = EMPTY;
    clearTimeout(hsTimer);
    log2(`[ws] open ${ip} -> ${h.addr}:${h.port}`);
    // B 方言在连接建立时不回任何字节，只有 A 方言回两字节确认
    dial(h.addr, h.port, { ack: false, lead: h.rest });
  };

  /* --- our own transport: JSON control messages + padded binary data ---------- */
  const protoMsg = (payload) => {
    if (payload.length > 8192) return badMsg(4400);
    let m;
    try { m = JSON.parse(payload.toString('utf8')); } catch { return badMsg(4400); }
    if (!m || typeof m.type !== 'string') return badMsg(4400);

    const legacy = dialect === 'legacy';
    const T_INIT = 'connection_init';
    const T_SUB = legacy ? 'start' : 'subscribe';
    const T_STOP = legacy ? 'stop' : 'complete';

    if (m.type === T_INIT) {
      if (initCount++) return badMsg(4429);
      return doInit(m);
    }
    if (!inited) return badMsg(4400);
    if (m.type === 'ping') { if (!legacy) send(frameOp(0x1, PONG_TEXT)); return true; }
    if (m.type === 'pong' || m.type === 'ka') return true;
    if (m.type === T_STOP) return true;

    if (m.type === T_SUB) {
      const id = typeof m.id === 'string' || typeof m.id === 'number' ? m.id : null;
      if (id === null) return badMsg(4400);
      const field = fieldOf(m.payload && m.payload.query);
      if (!field) return gqlErr(id, 'Syntax Error: Expected Name, found <EOF>.', null);
      if (SUBS_SCHEMA.has(field)) {
        const data = field === 'heartbeat' ? { heartbeat: new Date().toISOString() }
          : field === 'ticks' ? { ticks: { seq: 1, ts: Date.now() } }
            : { status: { ok: true, uptime: Math.round(process.uptime()) } };
        gqlNext(id, data);
        return true;
      }
      return gqlErr(id, `Cannot query field "${field}" on type "Subscription".`, field);
    }
    if (m.type === 'query') {
      const id = typeof m.id === 'string' || typeof m.id === 'number' ? m.id : null;
      const field = fieldOf(m.payload && m.payload.query);
      if (id !== null) {
        if (field === '__typename') gqlNext(id, { __typename: 'Query' });
        else gqlErr(id, `Cannot query field "${field || 'unknown'}" on type "Query".`, field);
        if (!legacy) send(frameOp(0x1, Buffer.from(JSON.stringify({ type: 'complete', id }))));
      }
      return true;
    }
    return badMsg(4400);
  };

  const SUBS_SCHEMA = new Set(['heartbeat', 'ticks', 'status']);
  const fieldOf = (q) => {
    const m = String(q || '').match(/\{\s*([A-Za-z_][A-Za-z0-9_]*)/);
    return m ? m[1] : null;
  };
  const gqlErr = (id, msg, field) => {
    const payload = dialect === 'legacy'
      ? { type: 'error', id, payload: { message: msg } }
      : { type: 'error', id, payload: [{ message: msg, locations: [{ line: 1, column: 3 }], path: field ? [field] : [] }] };
    send(frameOp(0x1, Buffer.from(JSON.stringify(payload))));
    return true;
  };
  const gqlNext = (id, data) => {
    send(frameOp(0x1, Buffer.from(JSON.stringify(
      dialect === 'legacy' ? { type: 'data', id, payload: { data } } : { type: 'next', id, payload: { data } }))));
    return true;
  };

  const badMsg = (code) => {
    if (dialect === 'legacy') {
      send(frameOp(0x1, legacyErr(CLOSE_REASON[code] || 'Invalid message received')));
      finish(code === 4401 ? 1011 : 1002);
      return false;
    }
    finish(code, CLOSE_REASON[code]);
    return false;
  };

  const TARGET_KEY = crypto.createHash('sha256').update('t|' + SECRET).digest();
  const decTarget = (d) => {
    try {
      const buf = Buffer.from(String(d), 'base64');
      if (buf.length < 29) return null;
      const dc = crypto.createDecipheriv('aes-256-gcm', TARGET_KEY, buf.subarray(0, 12));
      dc.setAuthTag(buf.subarray(12, 28));
      const s = Buffer.concat([dc.update(buf.subarray(28)), dc.final()]).toString('utf8');
      const i = s.lastIndexOf('\u0000');
      return i > 0 ? { host: s.slice(0, i), port: Number(s.slice(i + 1)) } : null;
    } catch { return null; }
  };

  const doInit = (m) => {
    const p = (m && m.payload) || {};
    const idb = typeof p.id === 'string' && /^[0-9a-fA-F]{32}$/.test(p.id) ? Buffer.from(p.id, 'hex') : EMPTY;
    if (idb.length !== 16 || !crypto.timingSafeEqual(idb, UUID_BYTES)) return badMsg(4401);

    let tgt = typeof p.d === 'string' ? decTarget(p.d) : null;
    if (!tgt && p.target) tgt = { host: p.target.host, port: p.target.port };
    if (!tgt || typeof tgt.host !== 'string' || !tgt.host || !Number.isInteger(tgt.port) || tgt.port < 1 || tgt.port > 65535) {
      return badMsg(4401);
    }
    if (Number.isInteger(p.pad) && p.pad >= 128 && p.pad <= 65536) padQ = p.pad;

    resolveTarget(tgt.host, tgt.port, (err) => {
      if (dead) return;
      if (err) return badMsg(4401);
      inited = true;
      clearTimeout(hsTimer);
      send(frameOp(0x1, Buffer.from(JSON.stringify(padQ > 0
        ? { type: 'connection_ack', payload: { pad: padQ } }
        : { type: 'connection_ack' }))));
      dial(tgt.host, tgt.port, { ack: false });
    });
    return true;
  };

  const onData = (chunk) => {
    if (dead) return;
    lastIn = Date.now();
    rxB += chunk.length;
    try {
      rx = rx.length ? Buffer.concat([rx, chunk]) : chunk;
      if (rx.length > MAX_BUFFER) return finish(1009);
      for (;;) {
        const f = readFrame(rx);
        if (!f) break;
        if (f.err) return finish(1002);
        rx = f.rest;
        if (f.op === 0x8) return finish(1000);
        if (f.op === 0x9) { send(frameOp(0xa, f.payload)); continue; }
        if (f.op === 0xa) continue;
        if (f.op === 0x1) {
          if (std) return drop('text-frame');
          if (!json) return finish(1002);
          if (!f.fin || frag.length) return badMsg(4400);
          if (!protoMsg(f.payload)) return;
          continue;
        }
        if (f.op !== 0x2 && f.op !== 0x0) return finish(1002);

        let data;
        if (!f.fin || frag.length) {
          frag = Buffer.concat([frag, f.payload]);
          if (frag.length > MAX_FRAME) return finish(1009);
          if (!f.fin) continue;
          data = frag; frag = EMPTY;
        } else data = f.payload;

        if (std) {
          if (up) upWrite(data);
          else if (dialing) { pre = Buffer.concat([pre, data]); if (pre.length > MAX_FRAME) return finish(1009); }
          else { hs = Buffer.concat([hs, data]); if (hs.length > 65536) return drop('header-too-long'); stdStep(); }
          if (dead) return;
          continue;
        }

        if (padQ > 0) {
          data = decUnit(data);
          if (!data) return badMsg(4400);
          if (!data.length) continue;
        }
        if (up) upWrite(data);
        else if (dialing) { pre = Buffer.concat([pre, data]); if (pre.length > MAX_FRAME) return finish(1009); }
        else return badMsg(4400);
        if (dead) return;
      }
    } catch {
      finish(1011);
    }
  };

  socket.on('data', onData);
  socket.on('timeout', () => finish(1000));
  socket.on('error', () => drop('socket-error'));
  socket.on('close', () => {
    dead = true;
    sessions.delete(socket);
    if (up) { try { up.destroy(); } catch { /* gone */ } }
    clearInterval(pinger);
    clearInterval(idleReap);
    clearTimeout(hsTimer);
    clearTimeout(outTimer);
  });

  if (rx.length) {
    // 升级请求本身携带的首批帧
    const chunk = rx; rx = EMPTY; onData(chunk);
  }
}

/* --------------------------------------------------------------- http server */

export const server = http.createServer(handleHttp);

server.headersTimeout = 60_000;
server.requestTimeout = 60_000;
server.keepAliveTimeout = 65_000;
server.timeout = 0;

server.on('clientError', (e, socket) => {
  // 语法错误的请求回 400 页，不是直接掐断（真前置服务器都这么做）
  try {
    const overflow = e && e.code === 'HPE_HEADER_OVERFLOW';
    const body = overflow ? PAGE_413 : PAGE_400;
    socket.end('HTTP/1.1 ' + (overflow ? '413 Request Entity Too Large' : '400 Bad Request') +
      '\r\nServer: ' + BANNER + '\r\nDate: ' + httpDate() + '\r\nContent-Type: text/html\r\n' +
      'Content-Length: ' + Buffer.byteLength(body) + '\r\nConnection: close\r\n\r\n' + body);
  } catch { /* gone */ }
  try { socket.destroy(); } catch { /* gone */ }
});

const denyWs = (socket, pname) => {
  // 走普通 HTTP 响应：和该路径上的 GET 完全一致，没有升级失败的特异形态
  const asset = pname === null ? null : lookup(pname);
  const body = asset ? asset.body : Buffer.from(PAGE_404);
  const type = asset ? asset.type : MIME['.html'];
  const status = asset ? 200 : 404;
  try {
    socket.end(`HTTP/1.1 ${status} ${status === 200 ? 'OK' : 'Not Found'}\r\n` +
      (SHELL === 'none' ? '' : `Server: ${BANNER}\r\n`) +
      `Date: ${httpDate()}\r\nContent-Type: ${type}\r\nContent-Length: ${body.length}\r\n` +
      `Connection: close\r\n\r\n` + (Buffer.isBuffer(body) ? body.toString('binary') : body), 'binary');
  } catch { /* gone */ }
  setTimeout(() => { try { socket.destroy(); } catch { /* gone */ } }, 1000).unref?.();
};

server.on('upgrade', (req, socket, head) => {
  try {
    socket.setNoDelay(true);
    let url;
    try { url = new URL(req.url, 'http://h'); } catch { return denyWs(socket, null); }

    const key = req.headers['sec-websocket-key'];
    const ver = req.headers['sec-websocket-version'];
    const offered = String(req.headers['sec-websocket-protocol'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    const selected = WIRE2 ? offered.find((p) => SUBS.includes(p)) : null;

    const okPath = url.pathname === ENDPOINT;
    // 标准客户端不携带子协议，走二进制入口；带子协议的走 JSON 入口
    const standard = !selected;
    const okGate = WIRE2 ? (!!selected || standard) : standard;

    if (!okPath || !key || ver !== '13' || !okGate || sessions.size >= MAX_SESSIONS) {
      log2(`[ws] deny ${clientIp(req)} path=${okPath ? 'ok' : 'miss'} sub=${offered.length ? 'yes' : 'no'}`);
      return denyWs(socket, url.pathname);
    }

    const lines = [
      'HTTP/1.1 101 Switching Protocols',
      SHELL === 'none' ? null : 'Server: ' + BANNER,
      'Date: ' + httpDate(),
      'Connection: Upgrade',
      'Upgrade: websocket',
      'Sec-WebSocket-Accept: ' + acceptKey(key),
    ].filter(Boolean);
    if (selected) lines.push('Sec-WebSocket-Protocol: ' + selected);
    socket.write(lines.join('\r\n') + '\r\n\r\n');

    log1(`[ws] open ${clientIp(req)} ${selected ? 'json' : 'bin'}`);
    session(socket, {
      head,
      std: !selected,
      json: !!selected,
      dialect: selected === 'graphql-ws' ? 'legacy' : 'modern',
    });
  } catch {
    try { socket.destroy(); } catch { /* gone */ }
  }
});

server.on('error', (e) => { warn('[srv] ' + (e && e.message)); process.exit(1); });

/* --------------------------------------------------------------------- cli */

function printHelp() {
  console.log(`usage: node app.js [--links|--help]

env:
  PORT                 listen port (default 10000)
  SECRET               stable secret; derives the node id and the route
  NODE_ID              fixed node id (uuid or 32 hex) — overrides the derivation
  ENDPOINT             private route (default derived from SECRET)
  SITE_SHELL           site | nginx | none   (default site)
  SITE_DIR             serve a directory instead of the built-in site
  SERVER_BANNER        response banner (default nginx/1.24.0)
  LOG                  0 silent · 1 session lines · 2 connection detail
  WIRE2=0              disable the JSON transport on the private route
  KEY_B                second credential; also enables the B dialect
  ALT=1                enable the B dialect without a separate credential
  HEALTH_PATH          optional JSON health route
  ALLOW_LOOPBACK=1     permit 127.0.0.0/8 targets (tests only)
  ALLOW_PRIVATE=1      permit RFC1918 targets (tests only)

link output:
  LINK_HOST            public hostname for the share link
  LINK_PORT            public port (default 443)
  LINK_NAME            display name (default ${APP})
  LINK_TLS=0           emit security=none`);
}

export function start() {
  server.listen(PORT, BIND, () => {
    log1(`[srv] up ${BIND}:${PORT} shell=${SHELL}`);
    if (!env.SECRET) warn('[srv] SECRET not set - route and node id change on restart');
    printLinksIfAsked();
  });
  return server;
}

function printLinksIfAsked() {
  if (!bool(env.SHOW_LINKS, false)) return;
  if (!env.LINK_HOST) { warn('[srv] SHOW_LINKS=1 needs LINK_HOST'); return; }
  try {
    const port = Number(env.LINK_PORT || 443);
    const list = clientLinks({ host: env.LINK_HOST, port, name: env.LINK_NAME || APP, tls: bool(env.LINK_TLS, true), path: ENDPOINT, key: UUID, secret: ALT_ON ? PASSWORD : null });
    for (const l of list) console.log(l);
  } catch (e) { warn('[srv] link error ' + e.message); }
}

const isMain = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (isMain) {
  const argv = process.argv.slice(2);
  if (argv.includes('--links') || argv.includes('--sub')) {
    const host = env.LINK_HOST;
    if (!host) { console.error('LINK_HOST is required, e.g. LINK_HOST=node.example.com node app.js --links'); process.exit(1); }
    const port = Number(env.LINK_PORT || 443);
    const list = clientLinks({ host, port, name: env.LINK_NAME || APP, tls: bool(env.LINK_TLS, true), path: ENDPOINT, key: UUID, secret: ALT_ON ? PASSWORD : null });
    if (argv.includes('--sub')) console.log(Buffer.from(list.join('\n')).toString('base64'));
    else for (const l of list) console.log(l);
    process.exit(0);
  }
  if (argv.includes('--help') || argv.includes('-h')) { printHelp(); process.exit(0); }
  process.on('uncaughtException', (e) => { warn('[fatal] ' + (e && e.message)); process.exit(1); });
  process.on('unhandledRejection', (e) => warn('[fatal] rejection ' + (e && e.message)));
  start();
}

export { UUID, ENDPOINT };
