# edge-static-service

Lightweight static asset and mirror service. One Node process, one port, zero
runtime dependencies.

The service is a static origin with a deterministic object catalogue: pick a
site personality, and it serves a matching index page, a stable object list
(same name, same size, same ETag on every boot), `Range`/`206`, `ETag`/`304`,
`Last-Modified`, `HEAD`, a sitemap and a live counter endpoint.

## Layout

```
app.js                     entrypoint: HTTP server, asset service, config
site/surface.mjs           site personalities, catalogue, range handling
public/                    the static front end served in --site mode
  index.html
  404.html
  assets/main.1b8d33.css
  assets/app.7f3a91.js
  assets/img/logo.2a9c14.svg
  assets/manifest.8e1b22.json
  assets/sw.b7e4c3.js
test/surface.test.mjs      catalogue / range / etag behaviour
```

## Run

```bash
npm start                       # generated mirror catalogue on :8080
npm start -- --links            # same, plus endpoint/node id on stderr
npm run start:site              # serve public/ as a static site on :8080
SITE_DIR=public PROFILE=none PORT=3000 node app.js   # static files only
```

## Configuration

All settings come from the environment.

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | listen port |
| `BIND` | `0.0.0.0` | listen address |
| `PROFILE` | `mirror` | site personality: `mirror`, `video`, `gallery`, `cdn`, `nginx`, `none` |
| `SITE_DIR` | — | serve real files from this directory |
| `ASSET_DIR` | `public/assets` | stylesheet/script assets for the generated pages |
| `ENDPOINT` | generated | path that accepts the asset upgrade |
| `SECRET` | generated | shared secret for asset authentication |
| `NODE_ID` | derived | 32-hex node identity |
| `TLS_CERT` / `TLS_KEY` | — | enable TLS on the same port |
| `SERVER_BANNER` | `nginx/1.24.0` | `Server` header value |
| `HEALTH_PATH` / `HEALTH_BODY` | — / `{"status":"ok"}` | health probe |
| `MAX_FRAME` | `1M` | largest single asset frame |
| `MAX_BUFFER` | `4M` | per-connection read buffer ceiling |
| `PADQ` | `512` | padding quantum for the framing profile |
| `COALESCE_MS` | `3` | output coalescing window |
| `IDLE_TIMEOUT_MS` | `0` | reap idle links after this long; `0` = never |
| `QUIET` | `false` | suppress request logging |
| `BIN_A` / `BIN_B` | `false` | enable the binary dialects (B needs `KEY_B`) |

`PROFILE=none` with a `SITE_DIR` serves only the files on disk. With no
`SITE_DIR`, the process answers `404` for every ordinary request and serves
nothing.

## Endpoints

* `GET /` — index page
* `GET /dl/<object>` (or the profile's prefixes) — objects with Range support
* `GET /api/stats` — `objects`, `catalog_bytes`, `served_bytes`, `received_bytes`,
  `requests`, `uptime_s`
* `GET /dl/<object>` without a `Range` header — `416` for objects above
  `MAX_RANGE` (`Content-Range: bytes */<size>`); ask for a slice instead.
* `GET /sitemap.xml`, `GET /robots.txt`

## Tests

```bash
npm test
```

## License

MIT — see [LICENSE](LICENSE).
