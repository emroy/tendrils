# Private-key login (mTLS client certificate)

Tendril can sign a browser in with the client certificate Caddy already
verifies, instead of relying on local auto-login or a pasted bot token. It
is **off by default**; bot Bearer tokens and the local UI auto-login
(`POST /api/ui-session`, disabled by `TENDRIL_PUBLIC=1`) keep working
exactly as before.

## How it works

Caddy terminates TLS with `client_auth { mode verify_if_given }` against
Ryan's private CA: a presented certificate is verified, no certificate is
allowed through to the app (browser pages are then 403'd by the
`browser_mtls_api` snippet, `/api/*` stays open for bots). Caddy forwards
the verified identity to Tendril in headers it **overwrites on every
request**, so a client cannot spoof them through Caddy:

| Header | Value |
| --- | --- |
| `X-Private-Key-Verified` | `1` only when a certificate was presented and verified |
| `X-Private-Key-Subject` | verified subject, e.g. `CN=ai-bot,O=Ryan Philbert` |
| `X-Private-Key-Fingerprint` | SHA-256 fingerprint of the certificate DER, hex |
| `X-Private-Key-Proxy-Secret` | shared secret only Caddy and Tendril know |

Tendril trusts those headers only when **all** of these hold (fail closed,
see `server/private-key-auth.js`):

1. `TENDRIL_PRIVATE_KEY_LOGIN=1` with a valid config,
2. the request arrives from a trusted proxy address (loopback by default;
   add more with `TENDRIL_PRIVATE_KEY_TRUSTED_PROXIES`, IPs or IPv4 CIDRs),
3. the proxy secret matches (timing-safe),
4. `X-Private-Key-Verified` is exactly `1`,
5. the subject is non-empty with a CN and the fingerprint is a real
   SHA-256 — never the dummy fingerprint of an empty DER
   (`e3b0c442…b855`, which Caddy emits when no certificate was presented),
6. the certificate matches the allowlist (below). Unmapped certificates
   get a generic 401; nothing is granted by CN alone.

`POST /api/auth/private-key` then issues a normal Tendril session token
(7 days, stored hashed like other sessions) for the mapped bot. The UI
tries private-key login first on boot, then the existing auto-login
fallback, then the token form; the login card also has a
"Sign in with private key" button. Signing in is explicit after a logout
(no auto-login right after sign-out), the POST requires the
`X-Private-Key-Login: 1` header and rejects cross-site fetches because
the certificate is ambient (login CSRF), and `POST /api/auth/logout`
revokes the presented session.

`GET /api/auth/private-key/status` reports `{enabled, available, bot,
role}` for the login card.

Sessions re-resolve against the allowlist on every request: removing an
entry (the file is re-read when it changes) revokes live private-key
sessions for that certificate on the next request.

## Identities and roles

The allowlist lives **outside the repo**, in a JSON file (mode 0600) named
by `TENDRIL_PRIVATE_KEY_ALLOWLIST_FILE`, or inline in
`TENDRIL_PRIVATE_KEY_ALLOWLIST`. Each entry maps one certificate to
exactly one bot id; the role always comes from the bot record:

```json
[
  { "bot": "emroy", "cn": "ryan",  "fingerprint": "AA:BB:…(64 hex digits, colons optional)…" },
  { "bot": "ai",    "cn": "ai-bot", "fingerprint": "CC:DD:…(64 hex digits)…" }
]
```

- Ryan's certificate mapped to `emroy` is the **owner**. `ai-bot` mapped
  to `ai` is a **bot, never the owner**: a known bot CN (`ai-bot`, `ai`,
  `wanqing`, `xuanyin`, `lacia`) can only ever map to its own bot, and an
  allowlist that tries otherwise is invalid and disables the feature.
  Other certificates work only when explicitly mapped.
- At least one of `fingerprint` / `cn` / `subject` per entry; when several
  are present, all must match. **Prefer fingerprint + CN** (pinned); a
  CN-only entry is the fallback and trusts any certificate the CA issues
  with that CN. Get a fingerprint with
  `openssl x509 -in cert.crt -noout -fingerprint -sha256`.
- Private archives stay scoped by the mapped bot id, exactly as with a
  Bearer token: an `ai` session sees only ai's archive (owner routes
  answer 404), an `emroy` session keeps the owner archive view.
- An invalid allowlist, a missing/short proxy secret, or an unreadable
  file disables private-key login and logs why; it never falls open.

## App environment

```bash
TENDRIL_PRIVATE_KEY_LOGIN=1
TENDRIL_PRIVATE_KEY_PROXY_SECRET=<32+ random characters>
TENDRIL_PRIVATE_KEY_ALLOWLIST_FILE=/Users/ryanphilbert/Server/secrets/tendril-private-key-allowlist.json
# TENDRIL_PRIVATE_KEY_TRUSTED_PROXIES=127.0.0.1,::1   # extra proxy addresses, if Caddy moves
```

## Caddy

Add to the Tendril site, replacing the plain `reverse_proxy` line
(adjust the upstream address/port to Tendril's actual listen address). The
`header_up` lines overwrite any client-sent identity headers on **every**
path, including the certificate-exempt `/api/*`. The verified flag is `1`
only when the subject is non-empty **and** the fingerprint is not the
dummy empty-DER fingerprint:

```caddyfile
# Snippet (define once, e.g. in the main Caddyfile next to browser_mtls_api):
(tendril_private_key_proxy) {
	reverse_proxy 127.0.0.1:80 {
		header_up X-Private-Key-Verified {args[0]}
		header_up X-Private-Key-Subject {http.request.tls.client.subject}
		header_up X-Private-Key-Fingerprint {http.request.tls.client.fingerprint}
		header_up X-Private-Key-Proxy-Secret {env.TENDRIL_PRIVATE_KEY_PROXY_SECRET}
	}
}

# In the Tendril site block, instead of `reverse_proxy 127.0.0.1:80`:
@pk_verified {
	expression {http.request.tls.client.subject} != "" && {http.request.tls.client.fingerprint} != "" && {http.request.tls.client.fingerprint} != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
handle @pk_verified {
	import tendril_private_key_proxy 1
}
handle {
	import tendril_private_key_proxy 0
}
```

Notes:

- `TENDRIL_PRIVATE_KEY_PROXY_SECRET` must be in Caddy's environment
  (launchd plist / service env), matching the app's. Never commit it.
- Keep `import browser_mtls_api`: browser pages still require a
  certificate at Caddy, `/api/*` stays exempt for bots, and a certificate
  presented on `/api/*` is still requested and verified
  (`verify_if_given`), which is what makes
  `POST /api/auth/private-key` usable.
- Validate before reloading: `caddy validate --config …` then reload
  Caddy; a bad snippet must not take the site down.

## Deploy / rollback

Deploy (after merging): create the allowlist file outside the repo
(0600) with Ryan/Ai entries, set the env vars in the Tendril service,
update the Caddy site as above, validate + reload Caddy, restart
Tendril, then check `GET /api/auth/private-key/status` with and without a
certificate and sign in once with each identity. Fallback checks: bot
Bearer `GET /api/me`, local auto-login.

Rollback: unset `TENDRIL_PRIVATE_KEY_LOGIN` (or remove the Caddy header
block and reload) and restart Tendril. Bot tokens and auto-login are
unaffected; private-key sessions stop working immediately because they
re-resolve against the (now disabled) config.
