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

Session recordings, once turned on in `/admin` or with `GUACWEB_RECORDING` in `compose.yaml`, go to `./videos`.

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
2. Dials `guacd` and runs the Guacamole protocol handshake (`select` → `args` → `size`/`audio`/`video`/`image`/`timezone` → `connect`) using the connection settings from the token payload. The one exception is a terminal's `color-scheme`: the session page may send the colors its user picked, which guacd would let them change during the session anyway, and so not for a read-only session (see the notes on terminals under [Token examples by protocol](#token-examples-by-protocol)). For a token that [shares its target](#sharing-a-connection), it joins the target's open guacd connection instead, or opens it.
3. Upgrades the browser request to a WebSocket and bridges Guacamole protocol frames in both directions. The page is told `ready` with `$guacweb` in place of guacd's connection ID, which never leaves the server.

There is no database, no user store, no session store. The token *is* the session. (Open sessions are also kept in memory so the [admin console](#admin-console-admin) can list and watch them, and so pages on one target can share a session.)

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `GUACWEB_GUACD` | `127.0.0.1:4822` | `host:port` of `guacd`. |
| `GUACWEB_SECRET` | *(required)* | HMAC-SHA256 secret. Must match the signer. |
| `GUACWEB_LISTEN` | `:8080` | HTTP/HTTPS listen address. |
| `GUACWEB_TLS` | `0` | Set to `1` to serve HTTPS. Required for the browser's clipboard to sync by itself on non-localhost origins (a terminal's Copy and Paste work without it). |
| `GUACWEB_TLS_CERT` | *(optional)* | Path to PEM cert file. If empty, a self-signed cert is generated under `GUACWEB_TLS_DIR`. |
| `GUACWEB_TLS_KEY` | *(optional)* | Path to PEM key file. If empty, a self-signed key is generated under `GUACWEB_TLS_DIR`. |
| `GUACWEB_TLS_DIR` | `/tmp/guacweb-tls` | Directory for the auto-generated self-signed cert/key. Reused across restarts if still valid. |
| `GUACWEB_RECORDING` | *(unset: off)* | `on` or `off` (also `1`/`0`, `true`/`false`, `yes`/`no`): whether sessions are [recorded](#session-recording) by default. An admin can override it in `/admin`. |
| `GUACWEB_RECORDING_DIR` | `./videos` | Where recordings go, relative to the working directory (`/` in the image, so `/videos`). Read recursively: recordings in subfolders are listed too. |
| `GUACWEB_RECORDING_MAX_SIZE` | `10GiB` | When recordings under the directory pass this size, the oldest are deleted. Takes `500M`, `10GiB`, `1T` or plain bytes (powers of 1024). `0` means no limit. |
| `GUACWEB_SHARE_GRACE` | `10s` | How long a [shared session](#sharing-a-connection) keeps the place of someone who left, and stays open after the last person left, so that a reload comes back to it. A duration such as `10s` or `1m`; `0` lets go at once. |
| `TZ` | *(system; UTC in the image)* | Time zone of recording file names, e.g. `Asia/Taipei`. The binary carries its own time zone data. |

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
  "meta": {
    "id": "u123",
    "name": "Alice"
  },
  "share": "single-operator",
  "exp": 1735689600
}
```

`parameters` keys are whatever `guacd` requires for the chosen protocol (see [Guacamole protocol reference](https://guacamole.apache.org/doc/gug/configuring-guacamole.html#connection-configuration)). Missing keys are sent as empty strings. `exp` is a Unix timestamp; omit for no expiry.

`meta` is optional: labels for the session, such as who it was opened for.

- Keys are up to you. `guacweb` gives none of them a meaning: `id` and `name` above are only an example.
- Values must be strings, as in `parameters`. A number or anything else makes the token invalid.
- The [admin console](#admin-console-admin) shows each pair as a `[key value]` label on the live session and on its recording, in the token's order. The recording's sidecar keeps them.
- The session page never shows them. Still, a token is signed, not encrypted: whoever holds it can read its `meta`, just like its `parameters`.
- Versions of `guacweb` without `meta` ignore it, so signers can add it before `guacweb` is upgraded.

`share` is optional: what happens when someone else opens the same target. `separate` (the default), `single-operator`, `multi-operator` or `exclusive`; see [Sharing a connection](#sharing-a-connection). Any other value makes the token invalid. Versions of `guacweb` without `share` ignore it and keep every session separate.

### Token examples by protocol

The bundled `sign` subcommand prints a token to stdout. Examples assume `GUACWEB_SECRET` is exported. `--title=…` sets the page title, `--meta=key=value`, once per pair, sets `meta`, and `--share=…` sets `share`.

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

The session page asks the remote desktop for the size of the browser window. RDP and SSH get it in device pixels with a matching DPI (192 on a 2× screen), so they stay sharp at their usual size. VNC has no DPI, so a VNC desktop is asked for in CSS pixels: on a 2× screen it shows at its usual size, slightly soft, instead of at half size. A VNC server that cannot resize keeps its own size, scaled to fit the window. The remote's pointer replaces the browser's, at the size the remote drew it, so a terminal's I-bar keeps its size on a 2× screen too.

On a terminal (SSH, telnet, Kubernetes) the **Aa** tab at the top right sets the text size and colors while the session runs: six color schemes, guacd's four plus Solarized dark and light. ⌘ or Ctrl with `+`, `−` and `0` change the size as well, as in terminal apps, so those keys no longer reach the terminal. The browser keeps the choice, and later sessions start with it. **Reset**, like `0` for the size alone, goes back to 100% and the token's `color-scheme` (or guacd's default). A read-only session (`read-only=true`) starts as the token says and shows no tab, as guacd lets it change neither.

Meta (⌘ on a Mac, the Windows key elsewhere) never reaches a terminal, as ⌘ never reaches Terminal.app: the browser's own ⌘ shortcuts work instead, so ⌘R reloads. ⌘C copies the text last selected in the terminal, until a click clears it, and ⌘V pastes, by handing the text to guacd's clipboard and pressing its Ctrl+Shift+V. The browser's Edit menu does the same on any system, and both work over plain HTTP too, where the page cannot read or write the clipboard by itself. A remote desktop (RDP, VNC) still gets Meta.

guacd 1.6.0's terminal keeps one Meta for its whole connection, shared by everyone in the session, and while Meta is down it ignores `c` and pastes on `v`, its own Cmd+C and Cmd+V. A Meta whose release went to another window, as when Win+Shift+S hands the keyboard to Windows, so left `c` and `v` broken for everyone until someone pressed Meta again. guacweb therefore drops Meta key events to a terminal on the server too, from every page and the admin console, whatever they send. Keys still held when the window loses focus (Ctrl+Tab, ⌘Tab, Alt+Tab) are let go of in the remote at once, in a terminal and a remote desktop alike, so none stays down for the others.

guacd redraws a running terminal without its lock when the font or colors change (1.5.5, and 1.6.0 still does), so the page keeps those changes away from guacd where it can:

- The size is a zoom on top of the token's `font-size`, never a change to it: a font change while the terminal was printing crashed guacd and ended the session in testing. A session starts at the saved zoom through the DPI it asks for, so text is sharp. A change during the session asks for fewer or more pixels, as resizing the window does, and the browser scales the display: slightly soft until the next session.
- The saved colors go to guacd with the session's other settings: the tunnel takes `color-scheme=` (up to 1 KiB) in place of the token's. Sent over guacd's `argv` stream as a session started, they left a few cells in the old colors in testing. Colors changed later in the session do go over `argv`, and in testing that neither crashed guacd nor left a cell behind, even while the terminal printed.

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
  meta: { id: String(user.id), name: user.name }, // optional, strings only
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
    --meta=id=u123 --meta=name=Alice \
    --ttl=5m
```

The browser then opens `https://guacweb.example.com/?token=<token>` and lands directly in the remote session.

## Sharing a connection

A token's `share` says what happens when several people open the same target:

| `share` | Someone who opens a target already open |
| --- | --- |
| `separate` *(default)* | gets a session of their own, as if nobody else were there. |
| `single-operator` | joins the session open there and watches. One person at a time has control: the first to come, until they give it to someone else or leave. |
| `multi-operator` | joins the session open there, and everyone in it types and points. |
| `exclusive` | is turned away until the session there ends: *Someone else is using this connection.* |

**The same target.** Two tokens are for the same target when they have the same protocol, `hostname` (in any case), `port` (a missing port is the protocol's default) and `username` (exactly), and also, for RDP, the same `domain`, `preconnection-id` and `preconnection-blob`; for VNC, the same `dest-host` and `dest-port`; for Kubernetes, the same `namespace`, `pod` and `container`. No other parameter counts, the password included: a page that joins gets the session already there, with its settings. Joining takes a signed token for the target, not its password.

**The first mode wins.** While a session is open on a target, its mode is the target's, whatever the next token says. Once the last session there has ended, the next token's mode applies.

### How a shared session works

In every mode but `separate`, guacweb opens the target's guacd connection itself and joins each page to it, as guacd's own connection sharing does for guacamole-client. guacd lets every user who joins type, so guacweb decides who may:

- Only while a page has control does guacweb pass on its keys, pointer, clipboard and uploads. When it loses control, guacweb lets go of any key or button it held down.
- Only one page sets the screen size and a terminal's colors: the person in control in `single-operator`; in `multi-operator`, whoever has been in the session longest.
- A read-only token (`read-only=true`) joins read-only in guacd as well, and never gets control.

Each page shows what it may do in a tab at the top: *Watching as K7QM*, *You have control* with how many are watching, or *Shared control*. In a terminal the tab sits at the top right, next to the text size tab; on a desktop it sits in the middle, tucked up but for a colored edge, and comes down under the pointer, so that it never covers windows' buttons. Its panel lists everyone by a four-letter ID that guacweb gives each page. In `single-operator`, whoever has control gives it to someone in the list; someone watching who wants it tells them their ID. Someone watching sees where the person in control points.

When the person in control leaves, their control waits for them for `GUACWEB_SHARE_GRACE` (10 seconds), and a reload takes it back. Then it goes to whoever has been there longest. When the last person leaves, the session stays open for as long, so that a reload does not start a new one; then guacweb closes it. A page keeps its place through a reload by an ID kept for its browser tab (`sessionStorage`), sent on the tunnel as `tab=` and never shown to anyone. A copy of the tab with the same ID takes the place over, and the first page is told *This session was opened again in another tab.*; a reload gives it a new ID.

When the remote side ends the connection, everyone in the session gets the same error.

A few things work differently in a shared session:

- guacd sends files from the remote side (downloads, SFTP) to the connection's owner, which in a shared session is guacweb itself, and guacweb turns them down. Uploads work for whoever has control.
- A terminal's text size and colors are everyone's: whoever sets the screen changes them for all, and the change is not kept for their later sessions. The session starts with the token's. (In `exclusive` they are the one person's, as in `separate`.)
- A recording is made once for the session, from guacweb's own connection: what guacd draws, and where anyone points.

### Checking before opening (`POST /api/check`)

A site can ask whether a page opened now with a token would get in, and as what:

```bash
curl -s https://guacweb.example.com/api/check \
    -H 'Content-Type: application/json' \
    -d '{"token": "eyJwcm90b2NvbCI6InNzaCIs..."}'
# → {"ok":true,"share":"single-operator","role":"viewer","connected":2}
```

The token is the credential, as on the tunnel: no cookie, and any origin may call it (`Access-Control-Allow-Origin: *`). `tab` is optional: a page's tab ID (`sessionStorage["guacweb.tab"]` on guacweb's origin), to ask about that page coming back.

| Field | Meaning |
| --- | --- |
| `ok` | Whether a page opened now gets in. |
| `share` | The mode the target follows now: its open session's, else the token's. |
| `role` | When `ok`: `operator`, who has control at once (everyone, in `multi-operator`), or `viewer`, who watches. A read-only token is always `viewer`. |
| `resume` | `true` if `tab` has a place in the session, an open page or control kept for it, which it would take back. |
| `reason` | When not `ok`: `in-use`, an `exclusive` session is open there, or `held`, its person just left and their place is kept for them. |
| `retry_after` | With `held`: the seconds until the place is free. |
| `connected` | How many pages have the target open. Admins are never counted. |

A bad body gets `400 {"error": "bad json"}`; a missing or bad token gets `401 {"error": "missing token"}` or `{"error": "invalid token: …"}`. The answer holds for the moment it is given: someone may take an `exclusive` target, or hand control on, before the page opens.

## Manual connect form (`/connect`)

For ad-hoc use by anyone who knows the secret, `guacweb` ships a tiny built-in form at `/connect`. The user picks a protocol, fills the connection fields, types the secret, and clicks Connect. The **Token** section holds what goes into the token besides the connection: the page title, what happens when others open the same connection (the token's [`share`](#sharing-a-connection)), the token's [`meta`](#token-format) (**+ Add** a row per key and value; blank rows are skipped), when it expires, and the secret that signs it.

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

`/admin` shows every open session as a live, read-only thumbnail. Click one to watch it full-window, see who is in a [shared session](#sharing-a-connection), or [take control](#taking-control) of it. Its **Recordings** tab plays, downloads, converts and deletes [session recordings](#session-recording). A token's [`meta`](#token-format) shows on its session and recording as `[key value]` labels, so you can tell who is on which screen. Anyone who knows `GUACWEB_SECRET` can sign in.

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

A good proof gets a session cookie (`HttpOnly`, `Path=/admin`) valid for 7 days. Over HTTPS it is `Secure; SameSite=None; Partitioned`, so `/admin` also works inside an `<iframe>` on another site (a dashboard that opens it framed): partitioned, the cookie is kept per top-level site, so a console framed by one site is signed in for that site only and any other site that frames or calls guacweb gets no cookie. Over plain HTTP it is `SameSite=Strict`. Every new login issues a fresh cookie, so signing in again pushes expiry out another 7 days. Sessions are signed with a key derived from the secret: changing `GUACWEB_SECRET` signs every admin out.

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

- Each tunnel that reaches guacd's `ready` is registered in memory under a random ID, and unregistered when the tunnel closes. A shared session is registered once, however many people are in it.
- Watching a session joins the existing guacd connection (`select` with its connection ID) with `read-only=true`. guacd ignores a read-only user's keyboard, mouse, clipboard and resize, and `guacweb` drops them before they reach guacd as well. guacd connection IDs never leave the server.
- When the user's tunnel closes, `guacweb` closes its viewers too, so a watching admin never keeps a remote session alive. A shared session's viewers close when the session does.
- A tunnel closes once guacd sends its user an error or a disconnect, even while the page's WebSocket stays open. guacd lets go of a page that sends nothing for 15 seconds, as a frozen background tab or a sleeping computer does; `guacweb` also lets go of a page that has not taken what it was sent within 15 seconds.

### Taking control

In a session's full-window view, **Take control** joins the admin to the session's guacd connection read-write, in any share mode, `separate` included. The admin's keys, pointer and clipboard then go to the session; Esc goes to it too. **Release control**, or closing the view, goes back to watching, and so does hiding the console's tab.

Nobody in the session is told. The admin is in nobody's list and `/api/check` does not count them, and guacweb keeps the admin's pointer from the others, though guacd shows every user where the others point. What the admin does still shows on everyone's screen: what they type, the windows and menus they open, what lights up under their pointer. An admin never changes the screen size or a terminal's colors. guacweb logs each time an admin takes control.

In a terminal the admin types and selects as anyone there does, with the session page's rules: Meta and ⌘ shortcuts stay the browser's, ⌘C (or the Edit menu's Copy) copies the text last selected in the session, and ⌘V (or Paste) types the text in through guacd's clipboard. guacd shares one selection and one clipboard among everyone in a terminal: the admin's selection shows on every screen and guacd sends its text to everyone, whose pages put it on their clipboards where the browser lets them; a paste leaves the text on guacd's clipboard for anyone's next Ctrl+Shift+V; and a right or middle click pastes that clipboard, as it does for anyone. In a remote desktop, Paste gives the session the text, for the admin to paste there, and Copy takes what the session last copied.

Endpoints, for scripting:

| Method and path | Auth | Description |
| --- | --- | --- |
| `POST /admin/login` | body `{"login": "<proof>"}` | Sets the session cookie and returns `{"exp": <unix>}`. Failures return `{"error", "now"}`, where `error` is `malformed`, `bad signature`, `expired` or `already used`. |
| `POST /admin/logout` | | Clears the cookie. |
| `GET /admin/sessions` | cookie | `{"sessions", "exp", "csrf", "recording"}`. Each session has `id`, `protocol`, `title`, `hostname`, `port`, `username`, `client`, `started`, `viewers`, `share`, `recording` (its recording's path) while it is recorded, and `meta` if its token has one. A shared session's `client` and `meta` are those of the page that opened it; it also has `participants`, in the order they joined, each with `id`, `role` (`operator` or `viewer`), `read_only`, `client`, `joined` and `meta`, and `waiting`, the ID whose control is kept for them while they come back. Never passwords. `recording` is the [recording settings](#endpoints). |
| `GET /admin/websocket-tunnel?id=…&csrf=…` | cookie and `csrf` | Read-only Guacamole WebSocket tunnel to one session, or with `control=1`, [control](#taking-control) of it. `csrf` comes from `/admin/sessions`: other origins on the same site (another port or subdomain) get the cookie sent along but cannot read it. |

Note: for RDP and VNC, guacd paces each connection to its slowest user, and a viewer counts as a user. An admin on a slow link, or a browser overloaded by many live thumbnails, slows down the screens it is watching. The console stops watching while its tab is hidden for the same reason.

Nobody in a session gets notice from `guacweb` that an admin watches it or takes control.

## Session recording

`guacweb` can record what every session shows. It is off unless `GUACWEB_RECORDING=on` or an admin turns it on:

```bash
docker run -d --name guacweb --network guac \
    -p 8080:8080 \
    -e GUACWEB_GUACD=guacd:4822 \
    -e GUACWEB_SECRET=18526c3504629cad83b6c247a40e93f9 \
    -e GUACWEB_RECORDING=on \
    -e GUACWEB_RECORDING_DIR=/videos \
    -e TZ=Asia/Taipei \
    -v "$PWD/videos:/videos" \
    djosix/guacweb:latest
```

### On or off

`/admin` → **Recordings** → *Record new sessions*:

- **Default** follows `GUACWEB_RECORDING`, or is off when it is unset.
- **On** and **Off** override it.

The choice is saved in `.guacweb-recording.json` in the recording directory, so it outlives restarts; pick **Default** to follow the variable again. It applies to sessions that start afterwards: a session is recorded from its start or not at all. A REC chip in the console's header says whether new sessions are recorded, and a REC light on its picture marks each live session being recorded.

### What a recording is

A recording is the session's Guacamole protocol stream, the format guacd itself writes with `recording-path`, gzipped as it is written. `guacweb` already relays everything guacd sends to the browser, so it only copies the drawing instructions to a file: nothing is decoded or encoded on the server.

- Recorded: everything drawn on the screen, and the user's mouse pointer.
- Not recorded: keystrokes, clipboard, audio, file transfers. Watching admins are not recorded either.
- Each recording `X.guac.gz` has a sidecar `X.guac.gz.json` with the session ID, protocol, title, host, port and username, the token's `meta`, the client address, start and end time, and screen size. Never passwords.
- Files are created with mode `0600`, folders with `0700`.

File names say when the session started, in local time with its UTC offset, and where it went:

```
20261207-153012+0800_rdp_alice@10.0.0.5_3389_3f9c2a1b.guac.gz
<start>_<protocol>_<user>@<host>_<port>_<first 8 characters of the session ID in /admin>.guac.gz
```

### Storage and rotation

- When recordings and their sidecars pass `GUACWEB_RECORDING_MAX_SIZE` (10 GiB by default), the least recently written recordings are deleted until they fit. Recordings in progress are never deleted.
- Rotation covers every recording under the directory, in subfolders too, including recordings other tools put there. Keep what must not be rotated somewhere else, or set the limit to `0`.
- It runs at startup, whenever a recording ends, and every 30 seconds while one is being written.

### When something goes wrong

- Recording never holds a session back. If the disk falls behind (256 batches waiting) or a write fails, that recording stops, is marked *Stopped early*, and the session carries on.
- Recordings reach the disk every 2 seconds. A crash loses at most the last 2 seconds; what was written still plays, marked *Interrupted*. On SIGTERM or SIGINT, `guacweb` finishes open recordings, waiting up to 5 seconds, before it exits.
- If recording is on at startup and the directory cannot be written, `guacweb` refuses to start.

### Playing, downloading, deleting

**Recordings** lists every `*.guac` and `*.guac.gz` under the recording directory, at any depth, newest first and grouped by the day they started: `team1/xxx.guac` is listed as such. Hidden files and folders, and symlinks, are skipped. Each recording is one line: its page title (*Untitled* if it has none) and `meta` labels, then its target, client address, file (its path under the recording directory), length and size.

- **Search** across the path, protocol, host, user, title, client and `meta` keys and values.
- **Filter** by field: **Filter** opens a panel with Title, Target, Protocol, From, Folder (once any recording sits in one), File (the path under the recording directory), Length and each `meta` key the recordings carry. A field matches part of its value, in any case, and a recording must match every field set and the search. Each field set shows as a chip beside the button: click it to change it, × to drop it, **Clear all** to drop every one and the search. A folder in a recording's file path filters to that folder.

  **Length** compares instead, with the whole seconds the Length column shows: `<5s`, `>=1m`, `>10s <2m` for both, or a length alone (`1:30`) for just that one. Write a length as `90`, `90s`, `1.5m`, `1m30s` or `2h`, or `1:30` and `1:02:03` as the column does. A recording with no known length matches no Length. To clear out sessions that ended at once, filter on `<3s`, select all, and **Delete**.
- **Play**: click a recording and it plays. Play and pause, drag the seek bar, skip 10 seconds back or forward, play at 0.5× to 32×. Keys: <kbd>Space</kbd> or <kbd>K</kbd> play and pause, <kbd>←</kbd> <kbd>→</kbd> (or <kbd>J</kbd> <kbd>L</kbd>) skip 10 seconds, 60 with <kbd>Shift</kbd>, <kbd>Home</kbd> and <kbd>End</kbd> jump, <kbd>,</kbd> and <kbd>.</kbd> change speed. A recording in progress plays up to the moment it is opened.
- **Select** with the boxes: <kbd>Shift</kbd>-click picks a range, a day's box the whole day, the box at the top everything listed. While anything is selected, a bar at the bottom of the window acts on it, however far down the list you are; <kbd>Esc</kbd> clears it.
  - **Download .guac**: one recording comes as a plain `.guac`; several come as one zip, folders kept.
  - **Download .mp4**: converted in the browser, see below; several come as one zip.
  - **Delete**. Recordings in progress cannot be deleted.

  The player can download the recording it plays, too.
- **Play a local file**: open or drop a `.guac` or `.guac.gz`. It is read in the browser and never uploaded.

`/player` is the same player as a page of its own. It needs no sign-in, because it only plays files the visitor opens from their own disk.

### Converting to MP4

The browser does the converting: it replays the recording off screen and encodes it with WebCodecs (`VideoEncoder`) as H.264, High, Main or Baseline profile, whichever it offers. The server only sends the recording. A frame is encoded only when the screen changed, at most at the chosen 5 to 30 fps, so idle time costs almost nothing and conversion runs much faster than real time. The whole video is kept in memory until it is saved. A browser without H.264 encoding in WebCodecs says so; download the `.guac` instead. Tested with Google Chrome 158.

### Endpoints

| Method and path | Auth | Description |
| --- | --- | --- |
| `GET /admin/recordings` | cookie | `{"recordings", "usage", "settings"}`. Each recording has `path` (relative, `/`-separated), `size`, `modified`, `active` while it is being written, and `meta` (its sidecar) if `guacweb` made it. `usage` counts the bytes of recordings and sidecars. |
| `PUT /admin/recordings/settings` | cookie and `X-CSRF-Token` | Body `{"mode": "default"}`, `"on"` or `"off"`. Returns the settings: `enabled` (are new sessions recorded), `mode`, `default`, `env` (`GUACWEB_RECORDING` as `on` or `off`, if set), `dir`, `max_bytes`. |
| `GET /admin/recordings/file?path=…` | cookie | One recording as stored. With `format=guac`, as plain `.guac`: finished recordings are then sent gzipped with `Content-Encoding: gzip`, for the browser to inflate, and `X-Guacweb-Length` gives the plain length. `download=1` makes it an attachment. |
| `POST /admin/recordings/download` | cookie and form field `csrf` | Form fields `path`, repeated: one zip of plain `.guac` files, folders kept. |
| `POST /admin/recordings/delete` | cookie and `X-CSRF-Token` | Body `{"paths": [...]}`. Returns `{"deleted": [...], "failed": {"<path>": "<reason>"}}`. |

The CSRF token is `csrf` from `/admin/sessions`.

### Overhead

Recording costs one gzip write, at gzip's fastest level, per batch guacd sends, plus a 64 KiB buffer and up to 256 queued batches per recording. How much depends on how much the screen changes. Two 60-second VNC sessions at 1280×800, measured on one machine:

| Session | Plain `.guac` | Recording (`.guac.gz`) | `guacweb` CPU, not recording → recording |
| --- | --- | --- | --- |
| Terminal printing 30 lines 4 times a second | 0.3 MiB | 0.16 MiB | 0.22 s → 0.39 s |
| Full-screen random text scrolling nonstop | 321 MiB | 233 to 241 MiB | 8.6 s → 10.4 s |

- Ordinary work (terminals, documents, forms) records at a few MiB to tens of MiB an hour. A screen that changes all the time records at up to gigabytes an hour; size `GUACWEB_RECORDING_MAX_SIZE` for the busiest sessions you expect.
- Screens arrive as PNG, JPEG or WebP images that are already compressed, so gzip mostly saves the base64 overhead on busy screens. Its default level made the terminal recording 11% smaller than the fastest level for 2.5 times the CPU, and the busy one 0.4% smaller for 6.7 times the CPU.
- As 10 fps MP4s, the busy recording came to 93 MiB and the terminal one to 1.4 MiB: MP4 pays off for busy screens, `.guac.gz` for quiet ones. Chrome converted them at 3 and 35 times real speed, and loaded the busy one into the player in 1.5 seconds.
- The Recordings tab reads the whole directory tree whenever it refreshes, every 10 seconds while it is open. Tens of thousands of files make that slow.

Recordings show everything on the screen, which can include personal data and whatever users type that appears on it. `guacweb` does not tell users they are recorded: check what notice or consent your organization requires.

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
