# guacweb

A minimal Go frontend for [`guacd`](https://guacamole.apache.org/) — replaces the official Apache Guacamole Java webapp with a single static binary. Other sites mint a signed token, redirect the user to `https://guacweb.example.com/?token=…`, and the browser gets a fullscreen RDP / VNC / SSH / telnet / Kubernetes session with full keyboard, mouse, touch, audio and clipboard support.

## Usage

Pull the image:

```bash
docker pull djosix/guacweb:latest
```

Run alongside `guacd`:

```bash
docker network create guac
docker run -d --name guacd --network guac guacamole/guacd
docker run -d --name guacweb --network guac \
    -p 8080:8080 \
    -e GUACWEB_GUACD=guacd:4822 \
    -e GUACWEB_SECRET=18526c3504629cad83b6c247a40e93f9 \
    djosix/guacweb:latest
```

Mint a test token and open it:

```bash
docker run --rm -e GUACWEB_SECRET=18526c3504629cad83b6c247a40e93f9 \
    djosix/guacweb:latest sign vnc \
    hostname=10.0.0.5 port=5900 password=secret --ttl=1h
# → eyJwcm90b2NvbCI6InZuYyIs...

open "http://localhost:8080/?token=eyJwcm90b2NvbCI6InZuYyIs..."
```

## Local development

A `compose.yaml` is included for end-to-end testing:

```bash
docker compose up --build              # guacd + guacweb on :8080
docker compose --profile ssh up        # …plus an SSH test target
docker compose --profile vnc up        # …plus a VNC test target
docker compose --profile rdp up        # …plus an RDP (xrdp) test target
```

Default secret in compose is `18526c3504629cad83b6c247a40e93f9`. Override with `GUACWEB_SECRET=… docker compose up`.

In the `/connect` form, the test targets take these settings:

| Profile | Hostname | Port | Username / password | Notes |
| --- | --- | --- | --- | --- |
| `ssh` | `sshd` | `2222` | `tester` / `tester` | |
| `vnc` | `vnc`  | `5900` | *(none)* / *(none)* | |
| `rdp` | `rdp`  | `3389` | `abc` / `abc` | **`security=rdp`** and tick **Ignore TLS certificate**. The `linuxserver/rdesktop` image uses xrdp, which only speaks legacy RDP encryption (or TLS with a self-signed cert) — not NLA. `security=any` lets guacd negotiate to NLA, which xrdp refuses with *"Server refused connection (wrong security type?)"*. Real Windows hosts can keep `security=any`. |

## How it works

```
browser  ──WebSocket──▶  guacweb  ──TCP──▶  guacd  ──RDP/VNC/SSH/…──▶  target
            ▲                  │
            └─ guacamole-common-js loads from guacweb itself
```

`guacweb`:

1. Verifies the `?token=` HMAC-SHA256 signature against `GUACWEB_SECRET`.
2. Dials `guacd` and runs the Guacamole protocol handshake (`select` → `args` → `size`/`audio`/`video`/`image`/`timezone` → `connect`) using the connection settings from the token payload.
3. Upgrades the browser request to a WebSocket and bridges Guacamole protocol frames in both directions.

There is no database, no user store, no session store. The token *is* the session. (Open sessions are also kept in memory so the [admin console](#admin-console-admin) can list and watch them.)

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `GUACWEB_GUACD` | `127.0.0.1:4822` | `host:port` of `guacd`. |
| `GUACWEB_SECRET` | *(required)* | HMAC-SHA256 secret. Must match the signer. |
| `GUACWEB_LISTEN` | `:8080` | HTTP/HTTPS listen address. |
| `GUACWEB_TLS` | `0` | Set to `1` to serve HTTPS. Required for browser clipboard access on non-localhost origins. |
| `GUACWEB_TLS_CERT` | *(optional)* | Path to PEM cert file. If empty, a self-signed cert is generated under `GUACWEB_TLS_DIR`. |
| `GUACWEB_TLS_KEY` | *(optional)* | Path to PEM key file. If empty, a self-signed key is generated under `GUACWEB_TLS_DIR`. |
| `GUACWEB_TLS_DIR` | `/tmp/guacweb-tls` | Directory for the auto-generated self-signed cert/key. Reused across restarts if still valid. |

## Token format

```
token = base64url( JSON_payload || HMAC_SHA256(JSON_payload, secret) )
```

Payload:

```json
{
  "protocol": "rdp",
  "parameters": {
    "hostname": "10.0.0.5",
    "port": "3389",
    "username": "admin",
    "password": "hunter2",
    "security": "any",
    "ignore-cert": "true"
  },
  "exp": 1735689600
}
```

`parameters` keys are whatever `guacd` requires for the chosen protocol (see [Guacamole protocol reference](https://guacamole.apache.org/doc/gug/configuring-guacamole.html#connection-configuration)). Missing keys are sent as empty strings. `exp` is a Unix timestamp; omit for no expiry.

### Token examples by protocol

The bundled `sign` subcommand prints a token to stdout. Examples assume `GUACWEB_SECRET` is exported.

**SSH** &mdash; password auth:

```bash
guacweb sign ssh \
    hostname=10.0.0.5 port=22 \
    username=root password=hunter2 \
    --ttl=1h
```

SSH with private key (paste the PEM as a single argument):

```bash
guacweb sign ssh \
    hostname=10.0.0.5 port=22 username=root \
    "private-key=$(cat ~/.ssh/id_ed25519)" \
    passphrase=mypass \
    --ttl=1h
```

**RDP** &mdash; common Windows host:

```bash
guacweb sign rdp \
    hostname=10.0.0.5 port=3389 \
    username=Administrator password=hunter2 \
    domain=CORP \
    security=any ignore-cert=true \
    --ttl=1h
```

**VNC**:

```bash
guacweb sign vnc \
    hostname=10.0.0.5 port=5900 \
    password=secret \
    --ttl=1h
```

The corresponding payload that gets signed for the SSH example is:

```json
{
  "protocol": "ssh",
  "parameters": {
    "hostname": "10.0.0.5",
    "port": "22",
    "username": "root",
    "password": "hunter2"
  },
  "exp": 1735689600
}
```

Then redirect the user to `https://guacweb.example.com/?token=<token>`.

## Integrating from another website

Your existing webapp signs a short-lived token and redirects (or `<iframe>`-embeds) the user to guacweb. Both sides must share the same `GUACWEB_SECRET`.

**Node.js**

```js
import crypto from "node:crypto";

function mintToken(secret, payload) {
  const json = Buffer.from(JSON.stringify(payload));
  const sig  = crypto.createHmac("sha256", secret).update(json).digest();
  return Buffer.concat([json, sig]).toString("base64url");
}

const token = mintToken(process.env.GUACWEB_SECRET, {
  protocol: "vnc",
  parameters: { hostname: "10.0.0.5", port: "5900", password: "secret" },
  exp: Math.floor(Date.now() / 1000) + 300, // 5 min
});

res.redirect(`https://guacweb.example.com/?token=${token}`);
```

**Python**

```python
import base64, hashlib, hmac, json, os, time

def mint_token(secret: bytes, payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":")).encode()
    sig = hmac.new(secret, raw, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(raw + sig).rstrip(b"=").decode()

token = mint_token(
    os.environ["GUACWEB_SECRET"].encode(),
    {
        "protocol": "ssh",
        "parameters": {"hostname": "10.0.0.5", "port": "22",
                       "username": "root", "password": "pw"},
        "exp": int(time.time()) + 300,
    },
)
```

**Go (via the bundled CLI)**

```bash
GUACWEB_SECRET=… guacweb sign rdp \
    hostname=10.0.0.5 port=3389 \
    username=admin password=hunter2 \
    security=any ignore-cert=true \
    --ttl=5m
```

The browser then opens `https://guacweb.example.com/?token=<token>` and lands directly in the remote session.

## Manual connect form (`/connect`)

For ad-hoc use by anyone who knows the secret, `guacweb` ships a tiny built-in form at `/connect`. The user picks a protocol, fills the connection fields, types the secret, and clicks Connect.

The secret never leaves the browser. The page does:

```
nonce  = random 16 bytes
ts     = current unix seconds
proof  = HMAC-SHA256(secret, nonce + ":" + ts + ":" + payload_json)
POST /connect  { ts, nonce, payload, hmac: proof }
```

The server recomputes the HMAC, checks `ts` is within ±30s, mints a token and returns it. The browser then `location.replace`s to `/?token=…`.

`ttl_seconds` in the payload sets the token lifetime. `0` (the form&rsquo;s default) mints a token with no `exp`, i.e. one that never expires &mdash; the same as `guacweb sign` without `--ttl`. Set a positive number of minutes in the form to make the token expire.

Note: `/connect` requires a secure context for `crypto.subtle` — use HTTPS in production, or `http://localhost` for local testing. Anyone with the secret can connect to anywhere `guacd` can reach, so put `guacweb` on a trusted network or behind a reverse proxy with additional auth if you don&rsquo;t want to expose `/connect` publicly.


## Admin console (`/admin`)

`/admin` shows every open session as a live, read-only thumbnail. Click one to watch it full-window. Anyone who knows `GUACWEB_SECRET` can sign in.

### Signing in

Both ways send a one-time login proof, never the secret:

```
proof = exp "." nonce "." hex( HMAC-SHA256(secret, "guacweb-admin-login:" + exp + ":" + nonce) )
```

- `exp` is the Unix second the proof expires, chosen by whoever mints it. `0` means it never expires.
- `nonce` is 8 to 64 characters from `[A-Za-z0-9_-]`.
- The server accepts a proof once, up to and including second `exp`.
- Used proofs are remembered in memory until they expire. A restart forgets them, so an unexpired proof works once more after a restart. A never-expiring proof is a standing credential until `GUACWEB_SECRET` changes.

There are two ways to use a proof:

- **Form**: type the secret on `/admin`. The page signs a proof in the browser, as `/connect` does, expiring 30 seconds from now on the server's clock.
- **Link**: open `/admin?login=<proof>`. The page takes the proof out of the address bar, then redeems it, so the tab can stay open and reload freely. Link previews and crawlers don't run the page's script, so they can't spend the proof.

A good proof gets a session cookie (`HttpOnly`, `SameSite=Strict`, `Path=/admin`, `Secure` over HTTPS) valid for 7 days. Every new login issues a fresh cookie, so signing in again pushes expiry out another 7 days. Sessions are signed with a key derived from the secret: changing `GUACWEB_SECRET` signs every admin out.

Mint a link with the bundled CLI. `--ttl` defaults to `10s`; `--ttl=0` never expires:

```bash
GUACWEB_SECRET=… guacweb admin-login --ttl=10s --url=https://guacweb.example.com
# → https://guacweb.example.com/admin?login=1796400010.3f9c….a41b…
```

Without `--url` it prints just the proof. From another website, mint it right before redirecting:

```js
import crypto from "node:crypto";

function adminLoginURL(base, secret, ttlSeconds = 10) {
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const nonce = crypto.randomBytes(16).toString("hex");
  const mac = crypto.createHmac("sha256", secret)
    .update(`guacweb-admin-login:${exp}:${nonce}`).digest("hex");
  return `${base}/admin?login=${exp}.${nonce}.${mac}`;
}
```

```python
import hashlib, hmac, secrets, time

def admin_login_url(base: str, secret: bytes, ttl_seconds: int = 10) -> str:
    exp, nonce = int(time.time()) + ttl_seconds, secrets.token_hex(16)
    mac = hmac.new(secret, f"guacweb-admin-login:{exp}:{nonce}".encode(), hashlib.sha256).hexdigest()
    return f"{base}/admin?login={exp}.{nonce}.{mac}"
```

### How watching works

- Each tunnel that reaches guacd's `ready` is registered in memory under a random ID, and unregistered when the tunnel closes.
- Watching a session joins the existing guacd connection (`select` with its connection ID) with `read-only=true`. guacd ignores a read-only user's keyboard, mouse, clipboard and resize, and `guacweb` drops them before they reach guacd as well. guacd connection IDs never leave the server.
- When the user's tunnel closes, `guacweb` closes its viewers too, so a watching admin never keeps a remote session alive.

Endpoints, for scripting:

| Method and path | Auth | Description |
| --- | --- | --- |
| `POST /admin/login` | body `{"login": "<proof>"}` | Sets the session cookie and returns `{"exp": <unix>}`. Failures return `{"error", "now"}`, where `error` is `malformed`, `bad signature`, `expired` or `already used`. |
| `POST /admin/logout` | | Clears the cookie. |
| `GET /admin/sessions` | cookie | `{"sessions", "exp", "csrf"}`. Each session has `id`, `protocol`, `title`, `hostname`, `port`, `username`, `client`, `started`, `viewers`. Never passwords. |
| `GET /admin/websocket-tunnel?id=…&csrf=…` | cookie and `csrf` | Read-only Guacamole WebSocket tunnel to one session. `csrf` comes from `/admin/sessions`: other origins on the same site (another port or subdomain) get the cookie sent along but cannot read it. |

Note: for RDP and VNC, guacd paces each connection to its slowest user, and a viewer counts as a user. An admin on a slow link, or a browser overloaded by many live thumbnails, slows down the screens it is watching. The console stops watching while its tab is hidden for the same reason.

The user being watched gets no notice from `guacweb`.

## Build and Push

### Prerequisites

Create a buildx builder and log in to Docker Hub:

```bash
docker buildx create --use
docker login
```

### Build and push multi-platform image

```bash
docker buildx build --push --platform linux/amd64,linux/arm64 -t "djosix/guacweb:latest" .
```
