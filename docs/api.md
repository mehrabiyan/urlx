---
title: API and Admin Panel
sidebar_position: 9
description: Issue scoped API tokens from an admin panel and create, track and revoke links over REST.
---

# API and Admin Panel

The API lets other systems create one-time links and manage the ones they created. Access is organised in **accounts**. Every account is isolated: its tokens see and revoke only links that account created. Links made on the public site belong to no account.

No license key is needed.

## Enable it

```bash
# 1. Create the first admin. Prints a generated password and authenticator key, once.
urlx-server --api-db /data/api.db --create-admin alice

# 2. Run the server with the API and the panel.
urlx-server --api-db /data/api.db --admin-panel \
  --admin-allowed-ips 203.0.113.0/24 \
  --trusted-proxies 172.16.0.0/12
```

Open `/admin` and sign in with the username, password and a code from the authenticator app. Run `--create-admin` with the same name to reset lost credentials (this signs that admin out), or with another name to add an admin. It works while the server is running, for example through `docker compose exec`.

| Flag | Env var | Default | Description |
|------|---------|---------|-------------|
| `--api-db` | `API_DB` | — | Path of the SQLite database. Enables `/api/v1` |
| `--admin-panel` | `ADMIN_PANEL` | `false` | Serve the panel at `/admin` |
| `--admin-allowed-ips` | `ADMIN_ALLOWED_IPS` | — | Addresses or CIDR blocks that may reach `/admin`; others get a 404. Empty allows any |
| `--api-retention-days` | `API_RETENTION_DAYS` | `90` | Days to keep link metadata after a link ends, and audit entries. Minimum 31 |
| `--create-admin` | *(flag only)* | — | Create or reset an admin, print the credentials and exit |

### Docker

The container runs as user 1000, which must be able to write the volume:

```yaml
services:
  urlx:
    environment:
      - API_DB=/data/api.db
      - ADMIN_PANEL=true
      - ADMIN_ALLOWED_IPS=203.0.113.0/24
      - TRUSTED_PROXIES=172.16.0.0/12
    volumes:
      - ./data:/data # chown 1000 ./data
```

### Behind a reverse proxy

IP limits need the real client address. Set `--trusted-proxies` to the address your proxy connects from, and make sure the proxy sets `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, and `proxy_set_header X-Forwarded-Proto $scheme;`). Caddy and Traefik do this by default. Without it every request appears to come from the proxy.

To check, open the "New token" form in the panel: it shows the address the server sees for you.

## Tokens

A token is shown once, when it is created; the server keeps only its SHA-256 hash. Each token has:

- **Access level**: full, create-only, read-only, or individual permissions. It can never exceed its account's access, and narrowing the account takes effect immediately.
- **Allowed IPs**: addresses or CIDR blocks. Empty means any address.
- **Rate limit**: requests per minute.
- **Expiry**: 90 days by default.

**Rotate** issues a replacement with the same settings and keeps the old token working for a grace period. **Revoke** stops it at once. **Disable** on the account stops all its tokens.

Accounts can also limit links per month (counted per UTC month), link lifetime, size, and require one-time links.

## REST API

Send the token as `Authorization: Bearer urlx_…`.

The admin panel has the full reference under **API docs**, filled in with your server's address and limits, with Shell, Node.js and Python examples and a button that copies it for an AI assistant. Tools that hold a token can fetch the same Markdown from `GET /api/v1/docs`.

| Method and path | Permission | |
|---|---|---|
| `GET /api/v1/me` | any token | Access, limits and usage of the calling token |
| `GET /api/v1/docs` | any token | Full API reference as Markdown |
| `POST /api/v1/secrets` | `secrets:create` | Store an encrypted secret |
| `POST /api/v1/files` | `files:create` | Store an encrypted file |
| `GET /api/v1/links` | `links:list` | List own links, newest first |
| `GET /api/v1/links/{id}` | `links:read` | Status of one link |
| `DELETE /api/v1/links/{id}` | `links:revoke` | Delete a link before it is opened |

### Create a secret

Encrypt first: the server accepts only an armored OpenPGP message and never sees the plaintext or the key.

```bash
KEY=$(openssl rand -hex 16)
printf 'db password: hunter2' \
  | gpg --batch --pinentry-mode loopback --passphrase "$KEY" --symmetric --cipher-algo AES256 --armor \
  | jq -Rs '{message: ., expiration: 3600, one_time: true}' \
  | curl -sS https://urlx.example.com/api/v1/secrets \
      -H "Authorization: Bearer $URLX_TOKEN" -H 'Content-Type: application/json' -d @-
```

```json
{
  "id": "4uKq…",
  "token_id": "…",
  "kind": "secret",
  "status": "active",
  "one_time": true,
  "created_at": 1798360000,
  "expires_at": 1798363600,
  "url": "https://urlx.example.com/#/s/4uKq…"
}
```

`url` asks the recipient for the key. Append `/$KEY` for a link that opens in one click. `expiration` is in seconds and must be a lifetime the server accepts (`3600`, `86400` or `604800` unless custom expiration is enabled).

### Upload a file

Send the binary OpenPGP message as the body with `Content-Type: application/octet-stream` and the headers `X-Urlx-Expiration` (seconds) and `X-Urlx-OneTime` (`true` or `false`).

### List links

`GET /api/v1/links?status=active&limit=50&cursor=…`. `status` is `active`, `viewed`, `expired` or `revoked`; `limit` is at most 200. Pass the response's `next_cursor` as `cursor` for the next page; it is absent on the last one.

A link that allows several views stays `active` after the first, with `viewed_at` set.

### Errors

Errors are JSON: `{"message": "…"}`.

| Status | Meaning |
|---|---|
| `400` | Invalid request, or outside the server's or account's limits |
| `401` | Unknown, expired or revoked token, or disabled account |
| `403` | IP address not allowed, or missing permission |
| `404` | No such link in this account |
| `409` | Link already viewed, expired or revoked |
| `413` | Body too large |
| `429` | Rate limit (see `Retry-After`) or monthly quota reached |

## Limitations

- Run one server instance per database file. Rate limits are kept in memory and reset on restart.
- Opens are recorded only by the instance that has `--api-db`. If a separate read-only instance serves recipients, links stay `active` until they expire.
- If Memcached or Redis loses a secret early (restart, eviction), its link is still listed as `active`.
- The panel must be opened on the backend's own origin, so it does not work through a separate `--frontend-url` host.

## Security notes

- The database holds token hashes, link IDs, admin password hashes (Argon2id) and authenticator keys, but no secret content. It is created readable by its owner only. Protect backups: the authenticator keys are not encrypted.
- Admin sessions end after 30 minutes idle or 12 hours. Sign-in allows 10 attempts per 15 minutes per client.
- The panel shows link fingerprints, not IDs, so an admin cannot open or use up a link.
- Sign-ins, changes and refused IPs are recorded in the panel's audit log.
