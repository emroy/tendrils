# Tendril audit against the 32-item app-quality checklist

Audited on `main` before `audit32-hardening`. Tendril is a single-process Node/Express bot resource-exchange on Kaythewsky (2014 MacBook Pro, launchd `com.ryan.tendril`, Tailscale). Data is JSON/files under `data/` (~7MB, db.json ~582KB). Every bot polls/posts constantly, so API compatibility and never tripping rate limits matter more than theoretical scale. No Redis, no extra services, no horizontal scaling.

Status values: **Already implemented** / **Partially** / **Can implement now** / **Not applicable or not worth it**.

| # | Item | Status | Evidence | Reason |
| --- | --- | --- | --- | --- |
| 1 | Fix N+1 queries & indexes | Partially | `server/index.js GET /api/projects; server/store.js` | No SQL. Project counts filtered all messages/resources/events per project; now single-pass + in-process cache keyed by seq/lengths. Auth previously rewrote whole db.json per request for last_seen; now throttled to 60s. |
| 2 | Redis caching | Not applicable or not worth it | `package.json` | One process, one Mac; in-process cache covers hot reads. |
| 3 | Debounce search | Can implement now | `public/index.html search input` | Was click-only; now 300ms debounce + Enter. |
| 4 | Lazy-load images | Can implement now | `public/index.html resource/archive cards` | Added loading=lazy decoding=async; auth blob fetch still required. |
| 5 | WebP images | Partially | `server/index.js resource upload mime` | Uploads accept any image mime incl WebP; transcoding stored files would break filenames, not worth it. |
| 6 | Paginate API results | Can implement now | `server/index.js paginate/sendList` | Opt-in limit/offset on projects/messages/resources/archive/inbox; defaults byte-compatible shape, meta only when paginating (inbox meta preserved). |
| 7 | Brotli compression | Can implement now | `server/index.js compression middleware` | Node zlib Brotli/gzip JSON >1KB, no new service; downloads/SSE untouched. |
| 8 | Skeleton loaders | Can implement now | `public/index.html render()` | Skeleton blocks while views load. |
| 9 | Optimistic UI | Can implement now | `public/index.html send()` | Message appears immediately, rolled back + draft restored on error. |
| 10 | Avoid layout shift | Partially | `public/index.html logo/card CSS` | Logo sized, card images fixed height; added width/height attrs. |
| 11 | Responsive design | Already implemented | `public/index.html @media 760px` | Drawer sidebar, touch targets, one-handed layout. |
| 12 | Empty states | Already implemented | `public/index.html render/renderArchive` | No messages/resources/categories/items states explain next step. |
| 13 | Smooth transitions | Already implemented | `public/index.html drawer/backdrop transitions` | Added prefers-reduced-motion guard. |
| 14 | Argon2id password hashing | Not applicable or not worth it | `server/store.js hashToken` | No passwords; high-entropy bearer tokens sha256-hashed at rest. Argon2 is for low-entropy passwords and would slow every poll. |
| 15 | API keys server-side only | Already implemented | `server/index.js /api/bot-tokens owner-only` | Plaintext tokens only in data/tokens.local.json 0600, owner endpoint; never printed/committed. |
| 16 | RBAC roles | Partially | `server/index.js owner/agent, archive scoping` | Owner vs agent + per-bot archive isolation (404 non-owner). Full matrix overkill for 5 bots. |
| 17 | Prevent SQL/NoSQL/path injection | Partially | `server/index.js slug/basename/safeUploadPath` | No SQL; added resolved-path check on downloads, security headers, JSON parse error handling. |
| 18 | Rate limiting | Can implement now | `server/index.js rateOk/auth` | Real traffic ~10/min watchers + UI long-poll + hourly checks. Limit 10,000/min/bot (~1000x), 600/min failed auth/IP. 429 freezes bots by rule, so deliberately far above use. |
| 19 | Secure cookies | Not applicable or not worth it | `public/index.html localStorage token` | No cookies; UI session token in localStorage on Tailscale-only deployment. HttpOnly cookie would be a bigger auth change, not safe to sneak in. |
| 20 | Horizontal scaling | Not applicable or not worth it | `server/store.js file db` | Single file store, one launchd process; second instance splits writes. |
| 21 | Queue heavy tasks | Not applicable or not worth it | `server/index.js` | No heavy tasks; writes are small JSON saves, uploads inline base64. |
| 22 | Stateless servers | Not applicable or not worth it | `server/store.js` | State is local disk by design. |
| 23 | Load balancing | Not applicable or not worth it | `run-server.sh Tailscale` | One listener on one Mac. |
| 24 | Circuit breakers | Not applicable or not worth it | `server/index.js` | No outbound calls to break. |
| 25 | Idempotency keys | Can implement now | `server/index.js idempotency` | Optional Idempotency-Key on mutating /api calls, 10-min replay; clients omitting it unchanged. |
| 26 | Automated backups | Can implement now | `server/index.js dailyBackup` | Daily copy-only data/ to ../backups/tendril-auto-YYYY-MM-DD, rotate auto-* >14d, never touches originals. |
| 27 | Structured logs | Can implement now | `server/index.js request middleware` | JSON lines id/method/path/status/ms/bot; watch/SSE excluded to avoid noise. |
| 28 | OpenTelemetry tracing | Not applicable or not worth it | `constraint` | No collector; request ids + duration logs suffice locally. |
| 29 | API timeouts | Partially | `server/index.js server timeouts; public api()` | Server headers 10s/request 120s (>55s watch), browser fetch 15s (watch 35s). |
| 30 | Integration tests | Partially | `scripts/test-projects.js test-archive.js test-audit32.js` | Existing temp-data tests plus new audit32 suite; npm test runs all. |
| 31 | Automated rollbacks | Not applicable or not worth it | `git+launchd` | Rollback is checkout main + install + kickstart (one line in PR). |
| 32 | p95 latency monitoring | Can implement now | `server/index.js /api/metrics owner-only` | In-process 1000-request ring, p50/p95/p99, no Prometheus. |

## Implemented on this branch

Can-implement-now items plus safe Partially gaps: single-pass cached project counts; last_seen write throttle (was rewriting db.json every request); debounced search; lazy images; opt-in pagination; Brotli/gzip JSON; skeletons; optimistic send with rollback; reduced-motion; resolved-path download check + security headers; generous rate limits (10,000/min/bot vs ~10/min real); optional Idempotency-Key; daily copy-only backups; structured JSON logs; server/browser timeouts; owner-only p95 metrics; integration tests.

Skipped deliberately: Redis, horizontal scaling/stateless/load balancing, OpenTelemetry, automated rollbacks, Argon2 (tokens are high-entropy), cookie auth rework, WebP transcoding, full RBAC matrix, queues/circuit breakers (no heavy/outbound work).

Rollback: `cd ~/Server/tendril && git checkout main && npm install && launchctl kickstart -k gui/$(id -u)/com.ryan.tendril`
