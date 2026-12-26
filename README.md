<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".docs/logo-dark.svg">
    <img alt="Blink" src=".docs/logo-light.svg" width="180">
  </picture>
</h1>

Share secrets that disappear. Once seen, forever gone.

**Live demo: [blink.malto.icu](https://blink.malto.icu)**

Blink is a self-hosted, end-to-end encrypted secret sharing app. Paste a password or generate one, get a one-time link - the secret is deleted the moment it's opened (or after the last of up to 5 views, if you allow more than one).

## How it works

1. You enter or generate a secret
2. The secret is encrypted **in your browser** using AES-256-GCM (Web Crypto API)
3. The encryption key `K` is split into two halves: `K1` (stays in the URL fragment, never sent anywhere) and `K2` (sent to the server)
4. The server masks `K2` with `HMAC-SHA256(K3, secret_id)` before storing it, where `K3` is a permanent secret that never leaves the server
5. Your browser also sends `SHA-256(K1)` at creation time - a one-way hash, not `K1` itself - so the server has something to check a reveal request against later, without ever having seen `K1`
6. When the recipient opens the link, their browser sends that same hash to prove it holds the real `K1`. If it matches, the server releases `K2` (and the ciphertext) and **immediately deletes the secret** (with a multi-view link, on the last allowed view) - it never reconstructs `K`, never decrypts, and never sees the plaintext. **Decryption happens entirely in the recipient's browser.**

## Architecture

<a href=".docs/architecture-light.png">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".docs/architecture-dark.png">
    <source media="(prefers-color-scheme: light)" srcset=".docs/architecture-light.png">
    <img alt="Blink architecture: browser encrypts and splits the key into K1/K2, sending only a SHA-256 hash of K1 (never K1 itself) alongside K2 to the server, which masks K2 with K3 and wraps the ciphertext with K4 for storage. On reveal, the server checks the K1 hash and releases K2 and the ciphertext without ever decrypting, then deletes the secret; the recipient's browser reconstructs K and decrypts locally" src=".docs/architecture-light.png">
  </picture>
</a>

The server gates every reveal (it decides whether to release `K2` at all), but it never performs the decryption itself: `K1` never crosses the network, and `K3`/`K4` never leave the server. See [Key architecture](#key-architecture) below for what each one protects against.

## Features

- **End-to-end encrypted** - AES-256-GCM with four-factor key splitting (K1 + K2 + K3 + K4)
- **View once** - secret is deleted on first read, atomically; or allow up to 5 views, and it goes with the last one
- **Files** - share a file up to 5 MB. Its name and type are encrypted along with its contents
- **Configurable expiry** - choose 1, 6, 24, or 48 hours, or 7 days; unviewed secrets are automatically purged at expiry
- **Email verification (optional)** - lock a link to a specific recipient; they must enter a 6-digit code sent to their inbox to reveal the secret. Wrong code 5 times → secret self-destructs
- **Passphrase (optional)** - the recipient must type it to reveal the secret. Same limit of 5 wrong attempts
- **View notifications (optional)** - get an email when your secret is viewed
- **Password generator** - configurable length, charset, with strength meter
- **Browser extension** - create a link from the popup, the right-click menu, or a floating button on any text selection, without opening the site ([separate repo](https://github.com/MALTOisHERE/blink-extension))
- **CLI** - create and reveal secrets from the terminal, same encryption and key split as the website ([separate repo](https://github.com/MALTOisHERE/blink-cli))
- **Light/dark theme** - defaults to light, remembers your choice
- **Rate limited** - 10 creates / 30 reads per minute, 3 email OTPs per hour, 20 secrets / 5 files / 20 view notifications per day, all per IP (per /64 network for IPv6)
- **No database** - in-memory store, ephemeral by design. Both pending secrets and rate-limiter state (daily usage counts, burst windows) survive a graceful restart (a deploy) via a snapshot to disk, deleted the moment it's reloaded - but a hard crash, `SIGKILL`, or power loss still loses everything in memory, by design, same as always
- **Security headers** - CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy

## Browser extension

**[Get it on the Chrome Web Store](https://chromewebstore.google.com/detail/kllkcgnchmiaopmnaokioeajmdmfccgi)** - Firefox and Edge are planned (manifest already carries a `browser_specific_settings.gecko` id for Firefox).

Same encryption model as the website - the secret is encrypted locally before anything leaves the browser - just reachable without a tab switch:

- **Popup** - create a link from a text or a generated password, with the same options as the website: expiry, recipient email, passphrase, number of views, and an email when it's viewed
- **Right-click menu** - select text on any page → "Send via Blink" → link copied to your clipboard
- **Floating selection button** - a small button appears next to any text you select on a page; click it for the same one-click link
- **Settings page** - turn the right-click menu and the floating button on or off, pick the default expiry, use your own server

The extension talks directly to a Blink server's API, `blink.malto.icu` by default - its settings page lets you point it at a self-hosted instance instead. It needs no server-side changes and lives in its own repo, [blink-extension](https://github.com/MALTOisHERE/blink-extension), versioned separately from the web app.

## CLI

A terminal client, [blink-cli](https://github.com/MALTOisHERE/blink-cli), using the same server API and client-side AES-256-GCM encryption/key-splitting as the website - links made by one decrypt on the other. `blink create` and `blink reveal` never take a secret, passphrase, OTP, or `K1` as a flag; both read from piped stdin or a masked interactive prompt. Install via Homebrew, Scoop, `.deb`/`.rpm`, `go install`, or a curl script - see that repo for details. Defaults to `blink.malto.icu`; point it at a self-hosted instance with `--server`, `$BLINK_SERVER`, or `blink config set server`.

## Key architecture

| Key | Lives where | Purpose |
|-----|-------------|---------|
| `K` | Recipient's browser only (never stored, never transmitted) | AES-256-GCM encryption key, reconstructed client-side at reveal |
| `K1` | URL fragment only | Never sent to the server - only `SHA-256(K1)` is, to prove the caller holds it |
| `K2` | Server memory (masked), then the recipient's browser | Stored as `K2 XOR HMAC(K3, id)`; released to the browser only after the `K1` hash check passes |
| `K3` | Server env var only | HMAC-masks K2 at rest - never transmitted anywhere |
| `K4` | Server env var only | AES-encrypts ciphertext at rest - never transmitted anywhere |

All four factors always required to decrypt, and the decryption itself (combining `K1` and `K2` into `K`, then AES-GCM-decrypting) happens exclusively in the recipient's browser - the server verifies, releases, and deletes, but never decrypts.

## Stack

- **Backend:** Node.js 22 + Express
- **Email:** Resend
- **Frontend:** Vanilla JS, Web Crypto API
- **Deploy:** Docker + nginx reverse proxy + Cloudflare

## Self-hosting

Run your own instance in a few minutes, then point the [browser extension](#browser-extension) or the [CLI](#cli) at it instead of blink.malto.icu.

### Requirements

- Docker and Docker Compose
- A domain with Cloudflare (or any reverse proxy) - optional for local testing, required to put it on the internet with HTTPS
- A [Resend](https://resend.com) account for email codes and view notifications (optional)

### Quick start

Pulls the prebuilt image - no clone, no build, no Node.js needed on the host:

```bash
mkdir blink && cd blink
curl -o docker-compose.yml https://raw.githubusercontent.com/MALTOisHERE/blink/main/docker-compose.yml

# Generate the two permanent server keys (do this once)
echo "SECRET_KEY=$(openssl rand -hex 32)" >> .env
echo "CIPHER_KEY=$(openssl rand -hex 32)" >> .env

# The container runs as user 1000, not root, and writes here
mkdir -p data && sudo chown 1000:1000 data

docker compose pull
docker compose up -d
```

Open `http://localhost:3001` - that's a real, working instance. `data/` (next to `docker-compose.yml`) holds everything the container persists across restarts: stats, graceful-restart snapshots, and logs. It is the only place it can write to: the rest of the container is read-only. Keep both keys: if either one changes, secrets still pending at that moment can no longer be opened.

To put it on a real domain, give it HTTPS, or enable email OTP, see Advanced below.

### Advanced

The container binds to `127.0.0.1:3001` only - put a reverse proxy in front for a real domain (see **nginx config** below), and set these in `.env` (copy from `.env.example` for the full list with explanations):

| Variable | Default | Description |
|---|---|---|
| `NODE_ENV` | `development` | Set to `production` to enable HTTPS redirect and HSTS |
| `PORT` | `3000` | Port to listen on |
| `HOST` | - | Your domain (e.g. `yourdomain.com`). Required in production. Also used for the logo in emails and the picture in link previews |
| `TRUSTED_PROXIES` | - | Extra IPs/CIDRs to trust client IPs from (e.g. a CDN's ranges), beyond the bundled reverse proxy. See `.env.example` |
| `SECRET_KEY` | - | K3 - HMAC-masks K2 at rest. Required in production. Generate with `openssl rand -hex 32` |
| `CIPHER_KEY` | - | K4 - AES-encrypts ciphertext at rest. Required in production. Generate with `openssl rand -hex 32` |
| `RESEND_API_KEY` | - | Resend API key. Required for email codes and view notifications |
| `EMAIL_FROM` | `Blink <noreply@yourdomain.com>` | Sender address (must be a verified domain in Resend) |
| `USAGE_RATE_LIMIT` | `20` | Secrets one IP can create per day |
| `FILE_RATE_LIMIT` | `5` | Of those, how many can be files |
| `NOTIFY_RATE_LIMIT` | `20` | View notification emails one IP can cause per day, counting one per view allowed |
| `BLINK_IMAGE_TAG` | `latest` | Which published image tag `docker-compose.yml` pulls/runs. Set to a short commit SHA to pin a build or roll back |

To pin a specific build (for example to roll back) instead of always running `latest`, set `BLINK_IMAGE_TAG=<short-sha>` in `.env` before pulling.

```nginx
server {
    listen 80;
    server_name blink.yourdomain.com;
    location / {
        proxy_pass http://127.0.0.1:3001;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $http_x_forwarded_proto;
    }
}
```

Then set `HOST` and `NODE_ENV=production` in `.env` and restart (`docker compose up -d`) to turn on the HTTPS redirect and HSTS.

### Development

Only needed to work on Blink's own source, not to self-host it - see Quick start above for that.

```bash
git clone https://github.com/MALTOisHERE/blink.git
cd blink
npm install
node server.js
```

Open `http://localhost:3000`.

Before opening a pull request, run `npm test` and `npm run lint`. The browser tests need Chrome, and are skipped without it; set `CHROME_PATH` if yours is in an unusual place.

### Commit messages

Commit subjects follow [Conventional Commits](https://www.conventionalcommits.org): `type: description`, lowercase, no period. `cliff.toml`/`cliff-site.toml` read this prefix to group entries on the `/changelog` page and in `CHANGELOG.md` - an unrecognized prefix just lands in "Other", so nothing breaks, but it won't be grouped usefully.

| Prefix | Use for | Changelog group |
|---|---|---|
| `feat:` | A new user-facing capability | Features |
| `fix:` | Something was broken/wrong, now correct | Bug Fixes |
| `perf:` | Faster, same behavior | Performance |
| `refactor:` | Internal restructuring, no behavior change | Refactor |
| `docs:` | Documentation only | Documentation |
| `style:` | Formatting/whitespace only (not CSS/UI) | Maintenance |
| `ci:` / `build:` / `test:` / `deploy:` / `security:` | Pipeline, dependencies, tests, infra | Maintenance |
| `chore:` | Routine maintenance that doesn't fit elsewhere | Chores |
| `chore(release):` | Version bump commits only (written by `release.yml` itself) | Skipped entirely |

The test that usually settles `feat` vs `fix`: if this commit didn't exist, would a user be *missing* something (`feat`), or would they be hitting *broken* behavior (`fix`)?

### CI/CD

- **`ci.yml`**: runs automatically on every push/PR to `main` (install, lint, test including in Chrome, `npm audit --audit-level=high`), and starts the image with `docker-compose.yml`'s restrictions to check that a secret survives a restart, even one that interrupts startup. Doesn't publish anything.
- **`build.yml`**: manual only. Actions tab → "Build and Publish Image" → "Run workflow". Runs its own lint+test first (same pattern as `release.yml`), then builds the Docker image and publishes it to GHCR as both `ghcr.io/maltoishere/blink:latest` and `ghcr.io/maltoishere/blink:<short-sha>` of whichever commit it was run against.
- **`release.yml`**: manual only. Actions tab → "Release" → "Run workflow" → pick `patch`/`minor`/`major`. Runs lint+test first, then bumps `package.json`'s version via `npm version`, commits, tags (`vX.Y.Z`), regenerates `CHANGELOG.md` and the `/changelog` page's data (via [git-cliff](https://git-cliff.org), parsing conventional-commit prefixes per `cliff.toml`/`cliff-site.toml`), pushes both commits and the tag, and publishes a GitHub Release with auto-generated notes. This only versions the source; it doesn't build or deploy.
- **`deploy.yml`**: manual only, intentionally decoupled from both releases and builds (cutting a version, building an image, and deploying are three separate decisions). Takes an optional `tag` input (default `latest`). Set it to any earlier build's short SHA (shown in that build's "Image publish summary") to roll back to that exact image instead - either way, the image must already exist on GHCR (published by `build.yml`) or the pull fails. SSHes into the VPS, syncs `docker-compose.yml` (via `git fetch` + `reset --hard`, never a plain `git pull`, so a dirty VPS checkout can never block a deploy), logs into GHCR with that run's own short-lived `GITHUB_TOKEN`, then pulls and restarts the requested image tag. Needs `VPS_HOST`, `VPS_USER`, `VPS_SSH_KEY`, and `VPS_HOST_KEY` set as repo secrets (Settings → Secrets and variables → Actions). `VPS_HOST_KEY` is the content of the server's `/etc/ssh/ssh_host_ed25519_key.pub`: the deploy connects to no other server, so update it if the VPS is reinstalled.

## Security model

| Threat | Mitigation |
|---|---|
| Server memory dump | `K2` stored masked with `HMAC(K3, id)` - useless without `K3` |
| Replay attack | Secret deleted from memory on its last allowed view (the first, by default) |
| Link interception | HTTPS enforced; `K1` lives only in the URL fragment and is never transmitted anywhere, not even to this app's own server |
| Browser history exposure | `K1` cleared from URL via `history.replaceState` immediately on page load |
| Offline decryption | Ciphertext alone is not enough - `K2` is only released after the server verifies a `SHA-256(K1)` match, and the server itself never decrypts, so a compromised server can't leak plaintext from a reveal in transit |
| Passive server compromise (DB dump, backend RCE, insider access to logs/memory) | Yields only masked/encrypted-at-rest `K2` and ciphertext - never `K1` or plaintext, since decryption happens exclusively in the recipient's browser, not on the server |
| Brute-force OTP or passphrase | 5-attempt limit per secret, then self-destructs; 30 reads/min/IP |
| Email rate abuse | 3 OTP emails per hour and 20 view notifications per day per IP |
| Brute-force IDs | UUID v4 (122 bits entropy) + rate limiting |
| XSS | Strict CSP (`script-src 'self'`); user content set via `textContent` |
| Host header injection | HTTPS redirect uses `process.env.HOST`, not `req.headers.host` |
| Break-in through the app | Container runs without root or Linux capabilities, and can write only to `/data` and `/tmp` |
| Memory exhaustion | 10 000 secret and 256 MB caps; 1h-7 day TTL (user-chosen); purge interval every 60s |

**What this doesn't protect against:** the server can tell that a secret is a file, and about how big it is. And like any browser-based encryption tool (Signal's web client and ProtonMail's webmail included), you're trusting this server to serve honest, unmodified JavaScript at the moment you load the page. An operator who actively tampers with the served frontend to target a specific visitor could still exfiltrate `K1` or the decrypted plaintext from that visitor's browser. What the key-splitting architecture above *does* rule out is every form of passive compromise - a database dump, a backend RCE, a subpoena for data at rest, an insider with server/log access - none of which can recover a secret without also controlling what JavaScript gets served at the exact moment someone opens that one link.

## Logging

Structured logging via [pino](https://getpino.io), end to end. Every `/api/*` request gets one access-log line (method, url, status, response time, a request id); static assets and plain page loads stay quiet to avoid one line per file on every page view. Every significant action a route handler takes (secret created/viewed/destroyed, OTP sent/verified, rate limits) logs under that same request id regardless of path, so a single request's whole story can be traced by id, and errors are never silenced by the quiet-static-assets rule.

Every log line goes to **both**:
- the console (pretty-printed by default, set `LOG_PRETTY=false` for raw JSON), for `docker logs` / a terminal
- a rotating file under `LOGS_DIR` (defaults to `data/logs`, the same Docker volume as `stats.json`), one file per day, gzipped after rotation, auto-deleted after 14 days, so nothing is lost across a container restart

**What never reaches a log line, regardless of `LOG_LEVEL`:** secret plaintext/ciphertext, OTP codes, passphrases, encryption keys, full secret ids (only the last 8 characters). An IP address is logged only when it goes over a rate limit, so abuse can be traced. Route handlers only ever log specific chosen fields (an id fragment, a boolean, a count), never a whole `req.body` or `req.headers` object, and pino's `redact` config is a backstop for those exact field names on top of that.

## Project structure

```
blink/
├── server.js                # Wires it together: middleware, routes, errors, start, shutdown
├── lib/
│   ├── create-secret.js     # POST /api/secret
│   ├── create-request.js    # What a create request may contain
│   ├── reveal-secret.js     # GET /api/secret/:id
│   ├── secret-store.js      # Pending secrets in memory, capacity, expiry, restart snapshot
│   ├── sealing.js           # K3/K4: protects what the store holds
│   ├── passphrase.js        # Passphrase hashing
│   ├── emails.js            # Verification codes and view notifications (Resend)
│   ├── limits.js            # Every rate limit, and its restart snapshot
│   ├── ratelimiter.js       # Fixed-window rate limiter
│   ├── stats.js             # Counters, saved once a minute
│   ├── data-files.js        # Safe reads and writes in data/
│   ├── security-headers.js  # CSP and the other headers
│   ├── pages.js         # Serves the HTML pages, with the site's own address filled in
│   ├── request-log.js       # One line per API request, without IPs or full ids
│   ├── logger.js            # Structured logging (pino): console + rotating file
│   ├── check-config.js      # Refuses to start on a bad configuration
│   ├── http-error.js        # An error that is answered to the client
│   └── formats.js           # Shapes of ids and keys
├── test/                    # node --test; helpers.js plays the browser's part, browser.test.js uses a real one (Chrome)
├── public/
│   ├── index.html       # Create page
│   ├── view.html        # View-once page
│   ├── about.html       # How it works & FAQ
│   ├── onetimesecret-alternative.html  # Blink compared with OneTimeSecret
│   ├── share-api-key.html  # Guide: sharing an API key
│   ├── changelog.html   # What's new (page shell; fetches changelog-data.html)
│   ├── app.js            # Create page: tabs, options, and making the link
│   ├── create/           # Its parts: password generator, file input, popups, the finished link
│   ├── view.js           # Reveal flow, passphrase and OTP flow
│   ├── shared/           # Used by both pages: encryption and key split, packing a file with its name, passphrase show/hide
│   ├── otp-boxes.js      # The six boxes for the emailed code
│   ├── eye.js            # Animated 3D eye on the home page (decorative, never reads the secret)
│   ├── features.js       # Runs the small loops in the home page's feature tiles
│   ├── pills.js          # Slides the outline between the expiry and views options
│   ├── matrix.js         # Decode effect while a password is generated (decorative)
│   ├── header.js         # Turns the header into a floating bar on scroll
│   ├── about.js          # FAQ accordion
│   ├── changelog.js      # Loads changelog-data.html (generated by release.yml) into changelog.html
│   ├── changelog-data.html  # Generated + committed by release.yml from commit history
│   ├── style.css          # Stylesheet entry point: imports css/ in cascade order
│   ├── css/               # One file per component or page; colors and sizes live in tokens.css
│   ├── theme-init.js      # Applies saved theme before first paint
│   ├── theme-toggle.js    # Light/dark toggle button
│   ├── version.js         # Shows the running app version in the footer
│   ├── logo-letters.svg / logo-accent.svg  # Header logo, two CSS masks so each part follows the theme
│   ├── logo.svg           # Footer logo, used as a CSS mask
│   ├── logo-intro.js      # The header logo's animation, on arrival and when the header moves
│   ├── favicon.svg        # Browser tab icon
│   ├── icons/             # Installed app, logo in emails, link preview picture
│   ├── manifest.json      # PWA manifest
│   └── sw.js / register-sw.js  # Offline-capable service worker
├── .github/workflows/
│   ├── ci.yml            # Lint, test, audit, run the container on every push/PR to main
│   ├── codeql.yml        # Static security analysis
│   ├── build.yml         # Manual: build + publish the Docker image to GHCR
│   ├── release.yml       # Manual: bump version, tag, publish a GitHub Release
│   └── deploy.yml        # Manual: pull + restart the published image on the VPS
├── Dockerfile
├── docker-compose.yml
├── cliff.toml            # git-cliff config for CHANGELOG.md
├── cliff-site.toml       # git-cliff config for public/changelog-data.html
├── CHANGELOG.md          # Generated + committed by release.yml from commit history
└── .env.example
```

To use your own branding when you self-host, replace `logo-letters.svg` and `logo-accent.svg` (header), `logo.svg` (footer), `favicon.svg` and `icons/` (installed app, emails, link preview) in `public/`. Every image is served by your own server.

## License

[AGPL-3.0](LICENSE)

Blink is free software: you can use, self-host, modify, and redistribute it under the terms of the GNU Affero General Public License v3. If you run a modified version as a network service, you must make your modified source available to its users. Self-hosting is and will always be fully featured and free.
