import test from 'node:test';
import assert from 'node:assert/strict';
import { createSurface, pickEndpoint, PROFILE_KEYS } from '../site/surface.mjs';

const site = createSurface({ profile: 'mirror' });
const get = (p, h = {}) => site.handle(p, 'GET', h);

test('index lists the catalogue', () => {
  const r = get('/');
  assert.equal(r.status, 200);
  const html = r.body.toString();
  assert.match(html, /Package Mirror/);
  assert.match(html, /debian-12\.5\.0-amd64-netinst\.iso/);
});

test('full object reports its exact size', () => {
  // Above MAX_RANGE a plain GET is refused; HEAD still reports the size.
  const head = site.handle('/dl/nginx-1.25.4.tar.gz', 'HEAD', {});
  assert.equal(head.status, 200);
  assert.equal(Number(head.headers['Content-Length']), 1208306);
  const r = get('/dl/nginx-1.25.4.tar.gz');
  assert.equal(r.status, 416);
  assert.equal(r.headers['Content-Range'], 'bytes */1208306');
});

test('small object still goes out whole', () => {
  const site2 = createSurface({ profile: 'mirror', assetDir: 'public/assets' });
  const r = site2.handle('/assets/main.1b8d33.css', 'GET', {});
  assert.equal(r.status, 200);
  assert.ok(r.body.length > 0);
});

test('range returns 206 with a bounded body', () => {
  const r = get('/dl/debian-12.5.0-amd64-netinst.iso', { range: 'bytes=0-99' });
  assert.equal(r.status, 206);
  assert.equal(r.body.length, 100);
  assert.equal(r.headers['Content-Range'], 'bytes 0-99/629145600');
});

test('suffix range', () => {
  const r = get('/dl/nginx-1.25.4.tar.gz', { range: 'bytes=-10' });
  assert.equal(r.status, 206);
  assert.equal(r.body.length, 10);
});

test('range past the end falls back to the no-range answer', () => {
  const r = get('/dl/nginx-1.25.4.tar.gz', { range: 'bytes=99999999-' });
  assert.equal(r.status, 416);
  assert.equal(r.headers['Content-Range'], 'bytes */1208306');
});

test('etag round-trips to 304', () => {
  const first = get('/dl/redis-7.2.4.tar.gz');
  const etag = first.headers.ETag;
  const again = get('/dl/redis-7.2.4.tar.gz', { 'if-none-match': etag });
  assert.equal(again.status, 304);
  assert.equal(again.body.length, 0);
});

test('large object never leaves whole', () => {
  const r = get('/dl/ubuntu-24.04-live-server-amd64.iso');
  assert.equal(r.status, 416);
  assert.ok(!r.stream);
});

test('unknown path is a 404 body, not null', () => {
  const r = get('/dl/nope.bin');
  assert.equal(r.status, 404);
});

test('profile none serves nothing', () => {
  assert.equal(createSurface({ profile: 'none' }).handle('/', 'GET', {}), null);
});

test('endpoint is a plain path under a served prefix', () => {
  for (const key of PROFILE_KEYS) {
    const ep = pickEndpoint(key);
    assert.match(ep, /^\/(?:[A-Za-z0-9._~-]+\/)*[A-Za-z0-9._~-]+$/);
    assert.ok(!ep.split('/').includes('..'));
  }
});

test('large object without Range is refused with 416 and a */size hint', () => {
  const r = get('/dl/ubuntu-24.04-live-server-amd64.iso');
  assert.equal(r.status, 416);
  assert.equal(r.headers['Content-Range'], 'bytes */2684354560');
  assert.equal(r.body.length, 0);
  assert.ok(!r.stream, 'must not hand back a stream for a full pull');
});

test('large object with Range still streams a bounded slice', () => {
  const r = get('/dl/ubuntu-24.04-live-server-amd64.iso', { range: 'bytes=0-1023' });
  assert.equal(r.status, 206);
  assert.equal(r.body.length, 1024);
});

test('HEAD on a large object answers 200 without a body', () => {
  const r = site.handle('/dl/ubuntu-24.04-live-server-amd64.iso', 'HEAD', {});
  assert.equal(r.status, 200);
  assert.equal(r.body.length, 0);
  assert.equal(Number(r.headers['Content-Length']), 2684354560);
});

test('generated index points at an asset that resolves', () => {
  const html = get('/').body.toString();
  const css = /href="(\/assets\/[^"]+\.css)"/.exec(html);
  assert.ok(css, 'index must link a stylesheet');
  const assetSite = createSurface({ profile: 'mirror', assetDir: 'public/assets' });
  const r = assetSite.handle(css[1], 'GET', {});
  assert.equal(r.status, 200);
  assert.match(r.headers['Content-Type'], /text\/css/);
});

test('asset lookup refuses traversal', () => {
  const assetSite = createSurface({ profile: 'mirror', assetDir: 'public/assets' });
  assert.equal(assetSite.handle('/assets/../../app.js', 'GET', {}).status, 404);
});

test('stats carries no session counters', () => {
  const r = get('/api/stats');
  const body = JSON.parse(r.body.toString());
  assert.equal(body.active_links, undefined);
  for (const k of ['objects', 'catalog_bytes', 'served_bytes', 'received_bytes', 'requests', 'uptime_s']) {
    assert.ok(k in body, k + ' missing');
  }
});

test('the asset alias serves the same bytes as the object it names', () => {
  const assetSite = createSurface({ profile: 'mirror', assetDir: 'public/assets' });
  const a = assetSite.handle('/assets/main.1b8d33.css', 'GET', {});
  const b = assetSite.handle('/assets/main.1b8d33.css', 'GET', { range: 'bytes=0-9' });
  assert.equal(b.status, 206);
  assert.equal(b.body.toString(), a.body.subarray(0, 10).toString());
});
