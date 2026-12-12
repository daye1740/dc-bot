// Public site surface.
//
// Each preset below is a complete static-site personality: the page text, the
// object catalogue and the cache headers it serves.
//
//   mirror  - package mirror. Download archives, large multi-GB objects.
//   video   - segmented media. Many 2-4 MB segments plus a playlist.
//   gallery - image host. Per-file MB-scale images.
//   cdn     - static assets. Small files with long-lived cache headers.
//   nginx   - stock welcome page, for a single-file deployment.
//   none    - no page at all.
//
// Everything served here answers as a file server: Range/206, ETag,
// Last-Modified, If-None-Match/304, Cache-Control and HEAD.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const BLOCK = 65536;
const MAX_RANGE = 1 << 20;

// A slice of a real file, read in place. The streaming path asks for many
// small slices of the same file, so loading the whole file once per slice is
// not an option.
function readSlice(file, start, end) {
  const out = Buffer.allocUnsafe(end - start);
  const fd = fs.openSync(file, 'r');
  try {
    let o = 0;
    while (o < out.length) {
      const n = fs.readSync(fd, out, o, out.length - o, start + o);
      if (n <= 0) break;
      o += n;
    }
    return o === out.length ? out : out.subarray(0, o);
  } finally {
    try { fs.closeSync(fd); } catch {  }
  }
}

// --- deterministic synthetic file bodies -----------------------------------
// A 2.5GB ISO obviously cannot be held in memory. Any byte range of it is
// however reproducible: the same block index always yields the same 64KB.
const blockCache = new Map();
const CACHE_MAX = 8;

function synthBlock(idx, seed) {
  const key = seed + ':' + idx;
  const hit = blockCache.get(key);
  if (hit) return hit;
  const b = Buffer.allocUnsafe(BLOCK);
  let s = (seed ^ Math.imul(idx + 1, 0x9e3779b9)) >>> 0;
  if (s === 0) s = 0x6d2b79f5;
  for (let i = 0; i < BLOCK; i++) {
    s ^= s << 13; s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5; s >>>= 0;
    b[i] = s & 0xff;
  }
  if (blockCache.size >= CACHE_MAX) blockCache.clear();
  blockCache.set(key, b);
  return b;
}

function synthRead(seed, start, end) {
  const out = Buffer.allocUnsafe(end - start);
  let o = 0;
  let pos = start;
  while (pos < end) {
    const idx = Math.floor(pos / BLOCK);
    const off = pos - idx * BLOCK;
    const n = Math.min(BLOCK - off, end - pos);
    synthBlock(idx, seed).copy(out, o, off, off + n);
    o += n;
    pos += n;
  }
  return out;
}

// --- catalogues ------------------------------------------------------------
// Sizes are written out rather than generated, so the listing is identical
// on every page load.
const CATALOGS = {
  mirror: [
    ['debian-12.5.0-amd64-netinst.iso', 629145600],
    ['ubuntu-24.04-live-server-amd64.iso', 2684354560],
    ['alpine-virt-3.19.1-x86_64.iso', 60817408],
    ['node-v20.11.1-linux-x64.tar.xz', 25260012],
    ['python-3.12.2-amd64.exe', 25800112],
    ['go1.22.1.linux-amd64.tar.gz', 66100324],
    ['rust-1.77.0-x86_64-unknown-linux-gnu.tar.xz', 200004512],
    ['postgresql-16.2.tar.bz2', 41002118],
    ['nginx-1.25.4.tar.gz', 1208306],
    ['ffmpeg-6.1.1.tar.xz', 9802144],
    ['redis-7.2.4.tar.gz', 3106778],
    ['openssl-3.2.1.tar.gz', 15400822],
  ],
  video: [
    ['seg/hd/0000-0119.m4s', 4194304],
    ['seg/hd/0120-0239.m4s', 4194304],
    ['seg/hd/0240-0359.m4s', 4194304],
    ['seg/hd/0360-0479.m4s', 4194304],
    ['seg/hd/index.m3u8', 4108],
    ['seg/sd/0000-0239.m4s', 2097152],
    ['seg/sd/0240-0479.m4s', 2097152],
    ['seg/sd/index.m3u8', 3906],
    ['poster/ep-01.jpg', 184322],
    ['poster/ep-02.jpg', 176110],
    ['subs/en.vtt', 12044],
    ['subs/zh.vtt', 13302],
  ],
  gallery: [
    ['i/2024/06/a1f3c9.jpg', 2418204],
    ['i/2024/06/b7d0e2.jpg', 1883110],
    ['i/2024/06/c91a44.jpg', 3102556],
    ['i/2024/06/d02b71.jpg', 1204930],
    ['i/2024/06/e5c8aa.jpg', 2744008],
    ['i/2024/06/f30d19.jpg', 990214],
    ['i/2024/06/g6e4b2.jpg', 1602330],
    ['i/2024/06/h8a7f5.png', 4102208],
    ['i/2024/06/i2c1d8.webp', 620144],
    ['i/thumbs/a1f3c9.jpg', 42112],
    ['i/thumbs/b7d0e2.jpg', 41208],
    ['i/thumbs/c91a44.jpg', 43902],
  ],
  cdn: [
    ['assets/app.7f3a91.js', 244108],
    ['assets/vendor.9c2e04.js', 812004],
    ['assets/main.1b8d33.css', 61042],
    ['assets/theme.dark.4e7f12.css', 20810],
    ['assets/fonts/inter-var.woff2', 118204],
    ['assets/fonts/jetbrains-mono.woff2', 74310],
    ['assets/img/logo.2a9c14.svg', 8104],
    ['assets/img/hero.6d0f77.webp', 184012],
    ['assets/manifest.8e1b22.json', 1204],
    ['assets/chunk.3c7d90.js', 94210],
    ['assets/chunk.5f2a11.js', 132904],
    ['assets/sw.b7e4c3.js', 4012],
  ],
};

const PROFILES = {
  mirror: {
    title: 'Package Mirror',
    prefixes: ['/dl/', '/assets/'],
    cache: 'public, max-age=86400',
    disposition: 'attachment',
    note: 'rsync mirror, hourly sync',
    catalog: 'mirror',
  },
  video: {
    title: 'Media Delivery',
    prefixes: ['/media/', '/seg/'],
    cache: 'public, max-age=21600',
    disposition: 'inline',
    note: 'HLS segments, edge cache',
    catalog: 'video',
  },
  gallery: {
    title: 'Image Host',
    prefixes: ['/i/', '/media/'],
    cache: 'public, max-age=604800',
    disposition: 'inline',
    note: 'direct image host',
    catalog: 'gallery',
  },
  cdn: {
    title: 'Static Assets',
    prefixes: ['/assets/', '/static/'],
    cache: 'public, max-age=31536000, immutable',
    disposition: 'inline',
    note: 'immutable asset origin',
    catalog: 'cdn',
  },
};

const MIME = {
  '.html': 'text/html; charset=utf-8', '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif',
  '.webp': 'image/webp', '.ico': 'image/x-icon', '.woff': 'font/woff', '.woff2': 'font/woff2',
  '.pdf': 'application/pdf', '.iso': 'application/octet-stream', '.xz': 'application/x-xz',
  '.gz': 'application/gzip', '.bz2': 'application/x-bzip2', '.exe': 'application/octet-stream',
  '.m4s': 'video/iso.segment', '.ts': 'video/mp2t', '.m3u8': 'application/vnd.apple.mpegurl',
  '.vtt': 'text/vtt; charset=utf-8', '.wasm': 'application/wasm',
};

const mimeOf = (name) => MIME[path.extname(name).toLowerCase()] || 'application/octet-stream';

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function human(n) {
  if (n >= 1 << 30) return (n / (1 << 30)).toFixed(1) + ' GB';
  if (n >= 1 << 20) return (n / (1 << 20)).toFixed(1) + ' MB';
  if (n >= 1 << 10) return (n / (1 << 10)).toFixed(1) + ' KB';
  return n + ' B';
}

// stable per-entry metadata: same name -> same size/mtime/etag on every boot
function entryMeta(profileKey, name, size) {
  const h = crypto.createHash('sha256').update(profileKey + '/' + name).digest();
  const seed = h.readUInt32BE(0);
  const daysAgo = 2 + (h[4] % 40);
  const mtime = Date.now() - daysAgo * 86400000 - (h[5] % 86400) * 1000;
  const etag = '"' + h.subarray(0, 8).toString('hex') + '-' + size.toString(16) + '"';
  return { seed, mtime, etag };
}

function catalogOf(key) {
  const rows = CATALOGS[key] || [];
  return rows.map(([name, size]) => {
    const m = entryMeta(key, name, size);
    return { name, size, ...m };
  });
}

// --- range parsing ---------------------------------------------------------
function parseRange(h, size) {
  const m = /^bytes=(\d*)-(\d*)$/.exec(String(h || '').trim());
  if (!m) return null;
  const [, a, b] = m;
  let start;
  let end;
  if (a === '' && b === '') return null;
  if (a === '') {
    const n = Number(b);
    if (!Number.isFinite(n) || n <= 0) return null;
    start = Math.max(0, size - n);
    end = size - 1;
  } else {
    start = Number(a);
    end = b === '' ? size - 1 : Number(b);
  }
  if (!Number.isFinite(start) || !Number.isFinite(end) || start > end || start >= size) return null;
  return { start, end: Math.min(end, size - 1) };
}

// --- page ------------------------------------------------------------------
function indexPage(profile, profileKey, items) {
  const total = items.reduce((a, x) => a + x.size, 0);
  const rows = items.map((x) => {
    const href = profile.prefixes[0] + x.name;
    return '<tr><td><a href="' + esc(href) + '">' + esc(x.name) + '</a></td>' +
      '<td class="n">' + human(x.size) + '</td>' +
      '<td class="n">' + new Date(x.mtime).toISOString().slice(0, 10) + '</td>' +
      '<td class="h">' + esc(x.etag.slice(1, 9)) + '</td></tr>';
  }).join('\n');

  return '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + esc(profile.title) + '</title>' +
    '<link rel="stylesheet" href="/assets/main.1b8d33.css">' +
    '</head><body>' +
    '<header><h1>' + esc(profile.title) + '</h1><p>' + esc(profile.note) +
    ' &middot; ' + items.length + ' objects &middot; ' + human(total) + ' total</p></header>' +
    '<main><table><thead><tr><th>Object</th><th class="n">Size</th><th class="n">Modified</th><th>ETag</th></tr></thead>' +
    '<tbody>\n' + rows + '\n</tbody></table></main>' +
    '<footer>index generated ' + new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC</footer>' +
    '</body></html>';
}

function notFoundPage() {
  return '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><title>404 Not Found</title>' +
    '<link rel="stylesheet" href="/assets/main.1b8d33.css"></head>' +
    '<body><main class="err"><h1>404 Not Found</h1>' +
    '<p>The requested object does not exist on this server.</p></main>' +
    '</body></html>';
}

const NGINX_INDEX = '<!DOCTYPE html>\n<html>\n<head>\n<title>Welcome to nginx!</title>\n</head>\n<body>\n' +
  '<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed and\n' +
  'working. Further configuration is required.</p>\n</body>\n</html>\n';

// --- surface ---------------------------------------------------------------
export function createSurface(opts = {}) {
  const profileKey = String(opts.profile || 'mirror').toLowerCase();
  const siteDir = opts.siteDir ? path.resolve(opts.siteDir) : '';
  const assetDir = opts.assetDir ? path.resolve(opts.assetDir) : '';
  const banner = opts.banner === undefined ? 'nginx/1.24.0' : String(opts.banner);
  const stats = typeof opts.stats === 'function' ? opts.stats : () => ({});

  const profile = PROFILES[profileKey] || null;
  const items = profile ? catalogOf(profile.catalog) : [];
  const byPath = new Map();
  if (profile) {
    for (const it of items) {
      for (const p of profile.prefixes) byPath.set(p + it.name, it);
    }
  }
  const indexBody = profile ? Buffer.from(indexPage(profile, profileKey, items)) : null;
  const notFound = Buffer.from(notFoundPage());

  const baseHeaders = () => (banner ? { Server: banner } : {});

  // real files on disk take precedence when SITE_DIR is set
  function diskFile(pathname) {
    if (!siteDir) return null;
    let rel;
    try { rel = decodeURIComponent(pathname).replace(/^\/+/, ''); } catch { return null; }
    if (rel === '') rel = 'index.html';
    if (rel.includes('\0') || rel.split(/[\\/]/).some((s) => s === '..')) return null;
    const full = path.resolve(siteDir, rel);
    if (full !== siteDir && !full.startsWith(siteDir + path.sep)) return null;
    try {
      const p = fs.statSync(full).isDirectory() ? path.join(full, 'index.html') : full;
      const st = fs.statSync(p);
      if (!st.size || st.size > (64 << 20)) return null;
      return { type: mimeOf(p), size: st.size, mtime: st.mtimeMs, etag: undefined, read: (a, b) => readSlice(p, a, b) };
    } catch { return null; }
  }

  // The generated pages point at /assets/*; those live in public/assets and
  // have to resolve even when SITE_DIR is not set, or the index ships a
  // stylesheet link that 404s on every load.
  function assetFile(pathname) {
    if (!assetDir || !pathname.startsWith('/assets/')) return null;
    let rel;
    try { rel = decodeURIComponent(pathname.slice('/assets/'.length)); } catch { return null; }
    if (!rel || rel.includes('\0') || rel.split(/[\\/]/).some((x) => x === '..')) return null;
    const full = path.resolve(assetDir, rel);
    if (!full.startsWith(assetDir + path.sep)) return null;
    try {
      const st = fs.statSync(full);
      if (!st.isFile() || !st.size || st.size > (64 << 20)) return null;
      return { type: mimeOf(full), size: st.size, mtime: st.mtimeMs, etag: undefined, read: (a, b) => readSlice(full, a, b) };
    } catch { return null; }
  }

  function synthFor(pathname) {
    const it = byPath.get(pathname);
    if (!it) return null;
    return {
      type: mimeOf(it.name), size: it.size, mtime: it.mtime, etag: it.etag,
      read: (a, b) => synthRead(it.seed, a, b),
    };
  }

  function serveObject(method, obj, headers) {
    const inm = headers['if-none-match'];
    if (obj.etag && inm && String(inm).split(',').some((t) => t.trim() === obj.etag)) {
      return { status: 304, headers: { ...baseHeaders(), ETag: obj.etag }, body: Buffer.alloc(0) };
    }
    const ims = headers['if-modified-since'];
    if (!inm && ims) {
      const t = Date.parse(ims);
      if (Number.isFinite(t) && Math.floor(obj.mtime / 1000) * 1000 <= t) {
        return { status: 304, headers: { ...baseHeaders(), ETag: obj.etag }, body: Buffer.alloc(0) };
      }
    }

    const range = parseRange(headers.range, obj.size);
    const common = {
      ...baseHeaders(),
      'Content-Type': obj.type,
      'Accept-Ranges': 'bytes',
      'Cache-Control': profile ? profile.cache : 'public, max-age=3600',
      'Last-Modified': new Date(obj.mtime).toUTCString(),
    };
    if (obj.etag) common.ETag = obj.etag;
    if (profile && profile.disposition === 'attachment') common['Content-Disposition'] = 'attachment';

    if (range) {
      let { start, end } = range;
      if (end - start + 1 > MAX_RANGE) end = start + MAX_RANGE - 1;
      const body = method === 'HEAD' ? Buffer.alloc(0) : obj.read(start, end + 1);
      return {
        status: 206,
        headers: {
          ...common,
          'Content-Range': 'bytes ' + start + '-' + end + '/' + obj.size,
          'Content-Length': String(end - start + 1),
        },
        body,
      };
    }

    // No range: the whole object.
    //
    // Small objects go out in one piece. A large GET is refused with 416 and a
    // Content-Range of */size: the client is told the object exists and how
    // big it is, but has to ask for a slice, which keeps one request from
    // pulling gigabytes out of a synthesised catalogue. HEAD still answers in
    // full, because a client that never asks for the body must not be told the
    // object is unusable.
    const outHeaders = { ...common, 'Content-Length': String(obj.size) };
    if (method === 'HEAD') return { status: 200, headers: outHeaders, body: Buffer.alloc(0) };
    if (obj.size > MAX_RANGE) {
      const r = { ...common, 'Content-Range': 'bytes */' + obj.size, 'Cache-Control': 'no-store' };
      return { status: 416, headers: r, body: Buffer.alloc(0) };
    }
    return { status: 200, headers: outHeaders, body: obj.read(0, obj.size) };
  }

  return {
    profile: profileKey,
    prefixes: profile ? profile.prefixes.slice() : [],

    // returns { status, headers, body }  (404 is a normal return, not null)
    handle(pathname, method, headers = {}) {
      // `none` means "no generated catalogue"; a SITE_DIR still serves files.
      if (profileKey === 'none' && !siteDir) return null;
      const m = method === 'HEAD' ? 'HEAD' : 'GET';

      if (profileKey === 'none') {
        const disk = diskFile(pathname);
        if (disk) return serveObject(m, disk, headers);
        return {
          status: 404,
          headers: {
            ...baseHeaders(), 'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': String(notFound.length), 'Cache-Control': 'no-store',
          },
          body: m === 'HEAD' ? Buffer.alloc(0) : notFound,
        };
      }

      if (pathname === '/' || pathname === '/index.html') {
        if (!profile) {
          const b = Buffer.from(NGINX_INDEX);
          return { status: 200, headers: { ...baseHeaders(), 'Content-Type': 'text/html', 'Content-Length': String(b.length) }, body: m === 'HEAD' ? Buffer.alloc(0) : b };
        }
        return {
          status: 200,
          headers: {
            ...baseHeaders(), 'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': String(indexBody.length), 'Cache-Control': 'public, max-age=300',
          },
          body: m === 'HEAD' ? Buffer.alloc(0) : indexBody,
        };
      }

      if (pathname === '/robots.txt') {
        const b = Buffer.from('User-agent: *\nAllow: /\nDisallow: /api/\n');
        return { status: 200, headers: { ...baseHeaders(), 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': String(b.length), 'Cache-Control': 'public, max-age=3600' }, body: b };
      }

      if (pathname === '/sitemap.xml' && profile) {
        const urls = items.map((x) => '  <url><loc>' + esc(profile.prefixes[0] + x.name) + '</loc><lastmod>' +
          new Date(x.mtime).toISOString().slice(0, 10) + '</lastmod></url>').join('\n');
        const b = Buffer.from('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + urls + '\n</urlset>\n');
        return { status: 200, headers: { ...baseHeaders(), 'Content-Type': 'application/xml', 'Content-Length': String(b.length), 'Cache-Control': 'public, max-age=3600' }, body: m === 'HEAD' ? Buffer.alloc(0) : b };
      }

      // Report the measured counters rather than placeholders, so /api/stats
      // matches what the process has actually moved.
      if (pathname === '/api/stats') {
        const s = stats() || {};
        // Public counters only. Session counts are operational detail, not
        // something an unauthenticated caller gets to read.
        const b = Buffer.from(JSON.stringify({
          objects: items.length,
          catalog_bytes: items.reduce((a, x) => a + x.size, 0),
          served_bytes: s.bytesOut || 0,
          received_bytes: s.bytesIn || 0,
          requests: s.requests || 0,
          uptime_s: Math.floor(process.uptime()),
        }) + '\n');
        return { status: 200, headers: { ...baseHeaders(), 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': String(b.length), 'Cache-Control': 'no-store' }, body: m === 'HEAD' ? Buffer.alloc(0) : b };
      }

      const disk = diskFile(pathname);
      if (disk) return serveObject(m, disk, headers);

      const synth = synthFor(pathname);
      if (synth) return serveObject(m, synth, headers);

      const asset = assetFile(pathname);
      if (asset) return serveObject(m, asset, headers);

      return {
        status: 404,
        headers: {
          ...baseHeaders(), 'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': String(notFound.length), 'Cache-Control': 'no-store',
        },
        body: m === 'HEAD' ? Buffer.alloc(0) : notFound,
      };
    },
  };
}

// Endpoint paths are drawn from the same family the catalogue uses, so the
// path always sits under a prefix the page already serves.
export function pickEndpoint(profileKey, rand = crypto.randomBytes) {
  const p = PROFILES[String(profileKey || '').toLowerCase()];
  if (!p) return '/' + rand(16).toString('hex');
  const prefix = p.prefixes[0];
  const catalog = CATALOGS[p.catalog] || [];
  const pick = catalog[rand(1)[0] % catalog.length] || [rand(8).toString('hex') + '.bin'];
  const base = String(pick[0]).split('/').pop();
  const ext = path.extname(base) || '.bin';
  const stem = base.slice(0, base.length - ext.length).replace(/[^A-Za-z0-9._-]/g, '') || 'index';
  return prefix + stem + '.' + rand(4).toString('hex') + ext;
}

export const PROFILE_KEYS = Object.keys(PROFILES).concat(['nginx', 'none']);
