# 5. Running other systems

System › Systems runs other ThothNAS servers from this one's web interface
(`modules/systems.py`). The browser only ever talks to the server it's on;
that server passes requests on to the others. So the others can be on a
network the browser can't reach, and systems on different ThothNAS versions
work together, since each serves its own pages.

## Adding a system

1. The owner gives the other system's address and a user's password there.
2. This server calls `POST /systems/api/enroll` there. The other system checks
   the password as its login page would, and answers with a key of its own
   for this server (a row in its `system_peers`). The password isn't kept.
3. This server stores the address and key in `systems`. An HTTPS
   certificate is pinned the first time it's seen (`cert_sha256`); if it
   changes later, requests stop until the owner accepts the new one.

Removing a system on either side ends it: the other side's key no longer
matches anything.

## A request passed on

Anything under `/systems/<id>/<path>` goes to `proxy()`, which sends
`<path>` to that system with these headers:

| Header | What |
|---|---|
| `X-TN-Sign` | `2 <peer id> <time> <nonce> <HMAC>` over the method, path, the headers below and the body's type |
| `X-TN-Body` | The body's SHA-256 (of nothing for a request without one) |
| `X-TN-User` | The user logged in here |
| `X-TN-Prefix` | `/systems/<id>` (nested, when a system is run through two others) |
| `X-TN-Via` | This server's name, shown on the other system's top bar |
| `X-TN-Node` | How this server reaches the other one, for what the browser must reach directly |

On the other system, `SignedRequests` (WSGI middleware, outside Socket.IO's
so the terminal is covered too) checks them before Flask sees the request:

- the key and signature match, the time is within two minutes and the
  nonce hasn't been seen (no replays);
- the user exists there and is in its `thothnas` group: being allowed here
  isn't enough;
- cookies are dropped: the signature alone logs the request in, for that
  request only;
- the body is the one signed. It is read (into memory, or a temporary file
  above 4 MB) only once the signature is right, so nobody without the key
  can make it spool anything, and given to the app from there. Without this,
  someone between two systems on plain http could change what a POST asks
  for. Version `1` signatures (older ThothNAS, no body) are taken for GET and
  HEAD without a body only.

It then sets `SCRIPT_NAME` to the prefix. From there it's an ordinary
request, and `url_for` gives addresses that come back through the first
server.

A WebSocket (a VM's console) is passed on the same way: `proxy_websocket`
(the same view, on a rule marked `websocket=True`, as werkzeug routes
WebSockets only to those) sends the signed handshake, then passes the bytes
both ways as they are until either side closes or the login here is signed
out. Like a VM's own console WebSocket, it is refused without an `Origin`
of this server's (`auth.websocket_from_here`): a browser sends the login
cookie with a WebSocket whatever page opens it.

## What a page must do

Nothing, mostly. Addresses from `url_for`, `get`/`post`/`put`/`del`,
`fetch`, `XMLHttpRequest`, `window.open` and links in the page get the
prefix: `base.html` sets `window.TN_BASE`, and `main.js` adds it. Two
exceptions:

- An address set some other way (`location.href = ...`, `img.src`, a link
  added after the click handler ran) goes through `tnUrl(url)`.
- Something the browser must reach on the system itself, such as an APT
  mirror on a port of its own, uses `nodeOrigin(port)`, never
  `location.hostname`. A WebSocket needs nothing: it comes through `proxy`
  like any request.

A link marked `data-tn-root` is left alone and goes to the server the
browser is on (the Systems menu, logout).

## Trust

A system's pages are served under `/systems/<id>/` on this server's own
address, so the browser gives them this server's origin. That's what makes the
pages work unchanged (same cookies, `fetch` to relative addresses, Socket.IO),
but it means a system's JavaScript runs with the logged-in administrator's
session here: it could call this server's API, open its terminal, and reach
every other system through `/systems/<other id>/`. Signing and certificate
pinning protect the requests between servers, not what a browser does with the
pages that come back. So adding a system means trusting it as much as this
one; the add dialog and the user guide say so. It's also off until the owner
turns it on (`systems_run_others`, `running_others()`): while off, `proxy()`
refuses every system, `add_system` refuses, and the switcher lists none, but
systems already added stay listed and can be edited or removed. `init_db`
turns it on where systems were added before it existed. Being run from
another system (`system_peers`, the enroll route) doesn't depend on it: that
trusts the other system, which is the point of adding this one there.

What is already limited: cookies never pass in either direction, a system
can't set one here (`Set-Cookie` isn't in `RESPONSE_HEADERS`), and the other
system checks for itself that the user is an administrator there.

Other well-known management tools live with the same risk, a managed machine
able to reach the one managing it, and say so or limit it:

- **Cockpit** loads other hosts' pages into one session when `AllowMultiHost`
  is on. Its `cockpit.conf(5)` says that JavaScript then runs without
  isolation, every system is open to attacks from the others, and the option
  should be on only when all hosts are trusted. The default depends on the
  distribution.
- **Proxmox VE** treats a cluster as one: its nodes share the cluster's
  configuration and root's SSH keys, and the web interface on any node passes
  requests on to the others, so root on one node is root on all of them,
  without anyone opening a page. ThothNAS trusts less than that.
- **Kubernetes** has the NodeRestriction admission plugin so that a taken-over
  node's kubelet can change only its own Node object and the pods bound to it,
  not the rest of the cluster.
- **Jenkins** had a run of bugs where a build agent could get the controller
  to do things for it, and added agent-to-controller access control to stop
  them; it is now always on.

Cockpit's answer (documented, and opt-in) is the closest to where ThothNAS is.

If this ever needs to change, the workable design is a port of its own for each
system (a listener from `listen.serve_web` that passes on only that system's
`/systems/<id>/` and answers nothing else), so the browser keeps its pages
apart from this server's: CORS stops them reading this server's replies and
`same_origin()` already refuses writes from another port. The session cookie
still reaches every port (cookies ignore ports), so no second login is needed;
naming it with the `__Host-` prefix would stop a system's page planting cookies
on other paths. The hard part is the reverse proxy: a host passed to ThothNAS
would need a host of its own per system, or systems kept on the same origin
there. The firewall (`services()`) and the Network page's interfaces would need
the ports too.

## Requests from a background task

`systems.remote(id)` gives a section an object whose `call()` sends a signed
request to that system from a task, as the user whose request made the object.
`Unreachable` means no answer, which is worth trying again; any other
`RuntimeError` is that system's own error, with its `status`.

Moving a VM (`modules/vmmigrate.py`) is built on it. The sender reads the VM
and sends it as it is; the receiver decides what fits and changes the
definition. Its routes, on the receiver, under `/kvm/api/migrate/`:

| Route | What |
|---|---|
| `POST check` | What's in the way, and the pools and networks to choose from. Changes nothing; `?final=1` once the choices are made |
| `POST begin` | Makes the files at their full size, under hidden names in the pool. Answers a new id and how much of each file an earlier try already brought |
| `POST <id>/chunk?file=&offset=` | One piece, at most 16 MB (`SPOOL_MEMORY`, so the signature check keeps it in memory). Zeros aren't sent |
| `POST <id>/finish` | Renames the files, defines the VM and its snapshots; on an error everything is put back. Asked again, it repeats its answer |
| `DELETE <id>` | Gives up and deletes what arrived |

How far each file got is written to `/var/lib/thothnas/vm-migrate/<id>.json`
after the piece is on disk, so a restart on either side loses nothing. An
earlier try is gone on with only if the file's size and time are still the same.
Copies nobody goes on with are deleted after two days.

## Testing

`tests/test_systems.py` runs a second server in the same process: signing,
refusals (wrong key, old time, replayed nonce, a user not allowed there), and
a request passed on with its prefix. The `remote-systems` section of
`tests/test_thothnas.py` adds the server to itself and runs pages through it.
