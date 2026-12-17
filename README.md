# Ntando Subdomains (beta)

Current version: `0.10.0-beta` (set `APP_VERSION` / `APP_CHANNEL` to override; both are shown in `GET /api/config`). Beta changes land on the `beta` branch and deploy to the `ntando-subdomains-beta` Render service; `main` stays stable.

Free subdomain claims on `BASE_DOMAIN` (default `ntando.opik.net`), built with FastAPI and deployable as a Render web service.

## Endpoints
- `GET /` sign-up page
- `GET /api/check?name=` availability
- `POST /api/claim` `{name, type: CNAME|A, target, email}` returns a `manage_token`
- `DELETE /api/claim/{name}` with header `X-Manage-Token` releases a name
- `GET /api/admin/claims`, `DELETE /api/admin/claims/{name}` with header `X-Admin-Key`
- `GET /api/claim/{name}/txt`, `POST /api/claim/{name}/txt` `{label, value}`, `DELETE /api/claim/{name}/txt?label=` manage TXT records (label starts with `_`, or empty for the name itself; max 5 per name; manage token or login)
- `GET /api/claim/{name}/txt?check=true` also reports whether each TXT record is visible in public DNS (`live`)
- `GET /api/me/export` (logged in) downloads all your names and TXT records as JSON
- TXT writes are limited to 20 per hour per IP, token rotation to 10
- `POST /api/claim/{name}/rotate-token` issues a new manage token and invalidates the old one
- `GET /api/system` public snapshot (version, uptime, database state, per-domain DNS automation), shown on `/status`
- `POST /api/feedback` `{message, contact}` beta feedback (5 per hour per IP); `GET /api/admin/feedback` lists it
- `GET /status` system status page, `GET /changelog` release notes
- `GET /health` (liveness), `GET /health/db` (readiness, 503 if the database is down), `GET /docs`

## Abuse controls
Reserved-name list, strict name validation, 3 names per email, 5 claims per IP per hour, CNAMEs cannot loop back into the domain, A records must be public IPv4.

## Deploy on Render
1. Render: New > Blueprint > pick this repo (reads `render.yaml`). `ADMIN_KEY` is generated for you.
2. Add a custom domain `ntando.opik.net` to the service. At your DNS host, CNAME `ntando` to the `*.onrender.com` address Render shows (remove any existing A record first).
3. Optional automatic DNS: put the domain on Cloudflare, then set `CF_API_TOKEN` (Zone: DNS Edit) and `CF_ZONE_ID`. Without them, claims are stored and the admin adds the records by hand.

## Extra domains (DNSHE)
`EXTRA_DOMAINS` (default `ntando.bot.cd,ntando.bbroot.com`, comma separated) serves more base domains next to `BASE_DOMAIN`. Claims on them are stored as the full hostname (e.g. `name.ntando.bot.cd`). Set `DNSHE_API_KEY` and `DNSHE_API_SECRET` (from my.dnshe.com, Manage domains, API Management) and records are created automatically in the DNSHE-hosted domain. Each extra domain can live in its own DNSHE account: set `DNSHE_API_KEY__<DOMAIN>` and `DNSHE_API_SECRET__<DOMAIN>` with the domain upper-cased and dots as underscores (e.g. `DNSHE_API_KEY__NTANDO_BBROOT_COM`); they override the shared keys for that domain only. Pass `domain` to `POST /api/claim` and `GET /api/check`; `GET /api/config` lists the domains.

## Storage
SQLite at `DATA_DIR` (default `data/`). On the free Render plan the disk is ephemeral, so claims reset on redeploy. Add a persistent disk (paid plan) and set `DATA_DIR=/var/data` for a real launch.

## Local run
    pip install -r requirements.txt
    ADMIN_KEY=test uvicorn app.main:app --reload
