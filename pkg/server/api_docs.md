# urlx API

urlx turns a secret (password, token, note or file) into a link that can be opened once and then disappears. This API creates such links and lets you list, check and revoke the ones your account created.

- Base URL: `{{.BaseURL}}`
- Authentication: `Authorization: Bearer <token>`
- Format: JSON in UTF-8. Timestamps are Unix seconds, durations are seconds, sizes are bytes.
- The caller encrypts. The server only accepts OpenPGP ciphertext and never sees the plaintext or the key.

## Rules for AI agents and integrations

1. Encrypt before sending, with a new random key for every link. Never send plaintext or the key to the API.
2. Read the token from the environment variable `URLX_TOKEN`. Never write the token, a key or a complete link to code, logs or commits.
3. Do not open a link to test it: a one-time link is used up by the first open. Use `GET /api/v1/links/{id}` to check its status.
4. Do not repeat a `POST` automatically after a timeout. The link may exist already, and a repeat creates a second one. List recent links first.
5. On `429` with a `Retry-After` header, wait that many seconds. On `429` without it, the monthly quota is used up and retrying will not help.
6. Do not retry `400`, `401`, `403`, `404`, `409` or `413`. Read `message` in the response and fix the cause.
7. Store the `id` of each link if you want to check or revoke it later. Store the key only if the link must be shown again.

## Connect

You need a token from the urlx administrator. It starts with `urlx_` and is shown only once, when it is created. A token can be limited to certain IP addresses, permissions, a request rate and an expiry date.

```bash
export URLX_TOKEN='urlx_...'
curl -sS {{.BaseURL}}/api/v1/me -H "Authorization: Bearer $URLX_TOKEN"
```

A `200` response shows what the token may do:

```json
{
  "account": "Billing system",
  "token": "Production server",
  "permissions": ["secrets:create", "links:list", "links:read"],
  "expires_at": 1806188399,
  "rate_limit": 60,
  "max_expiration": 0,
  "max_bytes": 0,
  "force_one_time": false,
  "monthly_quota": 500,
  "used_this_month": 4
}
```

`0` means no expiry for `expires_at`, no limit for `rate_limit` and `monthly_quota`, and only the server limit for `max_expiration` and `max_bytes`.

If it fails:

- `401`: the token is wrong, expired or revoked, or its account is disabled. Ask the administrator.
- `403` with "IP address not allowed": the request came from an address outside the token's list. Send the administrator the public IP of the machine that calls the API.

## Endpoints

| Method and path | Permission | Purpose |
|---|---|---|
| `GET /api/v1/me` | any token | Permissions, limits and usage of this token |
| `GET /api/v1/docs` | any token | This document as Markdown |
{{- if not .ReadOnly}}
| `POST /api/v1/secrets` | `secrets:create` | Create a link to an encrypted text |
{{- if .Uploads}}
| `POST /api/v1/files` | `files:create` | Create a link to an encrypted file |
{{- end}}
{{- end}}
| `GET /api/v1/links` | `links:list` | List links of this account |
| `GET /api/v1/links/{id}` | `links:read` | Status of one link |
| `DELETE /api/v1/links/{id}` | `links:revoke` | Delete a link before it is opened |
{{if .ReadOnly}}
This server is read-only: new links cannot be created here.
{{else}}
## Create a secret link

`POST /api/v1/secrets` with `Content-Type: application/json`

| Field | Type | Required | Description |
|---|---|---|---|
| `message` | string | yes | ASCII-armored OpenPGP message, encrypted with a passphrase. At most {{.MaxLength}} bytes |
| `expiration` | integer | yes | Lifetime in seconds: {{.Expiration}} |
| `one_time` | boolean | no | `true` deletes the secret when it is first opened. Default `false`{{if .ForceOneTime}}, but this server requires `true`{{end}} |

Success is `201`:

```json
{
  "id": "0RVocKComocjXeIdXnuh2C",
  "token_id": "5kQd0cSxVnK3mZbE8rTq1A",
  "kind": "secret",
  "status": "active",
  "one_time": true,
  "created_at": 1798391665,
  "expires_at": 1798395265,
  "url": "{{.LinkURL}}/#/s/0RVocKComocjXeIdXnuh2C"
}
```

Give the recipient one of these:

- `url` followed by `/` and the key: opens in one click. Anyone who has this link can open it.
- `url` alone, and the key through another channel: safer, the page asks for the key.

Use only letters and digits in the key, so it is safe in a URL. The part after `#` is never sent to the server.

### Shell (gpg, jq, curl)

```bash
KEY=$(openssl rand -hex 16)
printf '%s' "$SECRET" \
  | gpg --batch --pinentry-mode loopback --passphrase-file <(printf '%s' "$KEY") \
      --symmetric --cipher-algo AES256 --armor \
  | jq -Rs '{message: ., expiration: {{.ExampleExpiration}}, one_time: true}' \
  | curl -sS --fail-with-body {{.BaseURL}}/api/v1/secrets \
      -H "Authorization: Bearer $URLX_TOKEN" -H 'Content-Type: application/json' -d @- \
  | jq -r --arg key "$KEY" '.url + "/" + $key'
```

### Node.js (npm install openpgp)

```js
import { randomBytes } from 'node:crypto';
import * as openpgp from 'openpgp';

export async function createSecretLink(text, expiration = {{.ExampleExpiration}}) {
  const key = randomBytes(16).toString('hex');
  const message = await openpgp.encrypt({
    message: await openpgp.createMessage({ text }),
    passwords: [key],
  });
  const response = await fetch('{{.BaseURL}}/api/v1/secrets', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${process.env.URLX_TOKEN}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ message, expiration, one_time: true }),
  });
  const body = await response.json();
  if (!response.ok) throw new Error(`urlx ${response.status}: ${body.message}`);
  return { id: body.id, link: `${body.url}/${key}` };
}
```

### Python (standard library and the gpg command, Linux or macOS)

```python
import json, os, secrets, subprocess, urllib.request

def create_secret_link(text, expiration={{.ExampleExpiration}}):
    key = secrets.token_hex(16)
    read_fd, write_fd = os.pipe()
    os.write(write_fd, key.encode())
    os.close(write_fd)
    try:
        message = subprocess.run(
            ["gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase-fd", str(read_fd),
             "--symmetric", "--cipher-algo", "AES256", "--armor"],
            input=text.encode(), capture_output=True, check=True, pass_fds=[read_fd],
        ).stdout.decode()
    finally:
        os.close(read_fd)
    request = urllib.request.Request(
        "{{.BaseURL}}/api/v1/secrets",
        data=json.dumps({"message": message, "expiration": expiration, "one_time": True}).encode(),
        headers={"Authorization": f"Bearer {os.environ['URLX_TOKEN']}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        body = json.load(response)
    return {"id": body["id"], "link": f"{body['url']}/{key}"}
```
{{if .Uploads}}
## Create a file link

`POST /api/v1/files`. The body is the binary OpenPGP message, not armored and not multipart{{if .MaxFileSize}}, at most {{.MaxFileSize}}{{end}}.

| Header | Required | Value |
|---|---|---|
| `Content-Type` | yes | `application/octet-stream` |
| `X-Urlx-Expiration` | yes | Lifetime in seconds, same values as `expiration` above |
| `X-Urlx-OneTime` | no | `true` or `false`. Default `false`{{if .ForceOneTime}}, but this server requires `true`{{end}} |

The response is the same as for a secret, with `kind` set to `file`.

```bash
KEY=$(openssl rand -hex 16)
gpg --batch --pinentry-mode loopback --passphrase-file <(printf '%s' "$KEY") \
    --symmetric --cipher-algo AES256 --output - "$FILE" \
  | curl -sS --fail-with-body {{.BaseURL}}/api/v1/files \
      -H "Authorization: Bearer $URLX_TOKEN" -H 'Content-Type: application/octet-stream' \
      -H 'X-Urlx-Expiration: {{.ExampleExpiration}}' -H 'X-Urlx-OneTime: true' --data-binary @- \
  | jq -r --arg key "$KEY" '.url + "/" + $key'
```
{{end}}{{end}}
## Check, list and revoke links

```bash
# Status of one link
curl -sS {{.BaseURL}}/api/v1/links/$ID -H "Authorization: Bearer $URLX_TOKEN"

# Active links, newest first
curl -sS "{{.BaseURL}}/api/v1/links?status=active&limit=50" -H "Authorization: Bearer $URLX_TOKEN"

# Revoke: 204 on success
curl -sS -X DELETE {{.BaseURL}}/api/v1/links/$ID -H "Authorization: Bearer $URLX_TOKEN"
```

Query parameters of the list, all optional:

| Parameter | Description |
|---|---|
| `status` | `active`, `viewed`, `expired` or `revoked` |
| `limit` | 1 to 200, default 50 |
| `cursor` | `next_cursor` from the previous page |

The list response is `{"links": [...], "next_cursor": "123"}`. `next_cursor` is absent on the last page.

| Status | Meaning |
|---|---|
| `active` | Can still be opened. A link that allows several views stays active after the first, and `viewed_at` is set |
| `viewed` | One-time link that has been opened. Its content is gone |
| `expired` | Lifetime ended |
| `revoked` | Deleted before it ended |

You only ever see links your own account created. The content of a secret is never returned by this API.

## Errors

Every error is JSON with one field: `{"message": "..."}`.

| Code | Meaning | What to do |
|---|---|---|
| `400` | Invalid request, or outside the limits of the server or account | Read `message`, compare with `GET /api/v1/me` |
| `401` | Token unknown, expired or revoked, or account disabled | Get a new token |
| `403` | IP address not allowed, or permission missing | Ask the administrator |
| `404` | No such link in this account | Check the `id` |
| `409` | Link already viewed, expired or revoked | Nothing left to revoke |
| `413` | Content too large | Send less |
| `429` | Request rate or monthly quota reached | See rule 5 |
| `500`, `503` | Server problem | For `GET`, retry later. For `POST`, see rule 4 |
