# meshy client SDKs

Libraries for apps that talk to meshy daemons without being one: a desktop app, a phone, a script. A client
speaks the same encrypted protocol as the daemons, but only as a **caller**: it never listens and never sends a
`port`, so a daemon pins it like any peer and lists it under "callers" in `meshy peers`. It is never dialled,
queued for, or included in `sync all` / `act all`.

| SDK | Folder | Runs on | Dependencies |
|---|---|---|---|
| JavaScript | [`js/`](js/) | Node.js 18+, Electron (main process) | none |
| Swift | [`swift/`](swift/) | iOS 15+, macOS 12+, tvOS 15+, visionOS | none (CryptoKit) |
| Android (Kotlin) | [`android/`](android/) | Android API 21+, any JVM 11+ | none |

All three have the same shape:

```
client = MeshyClient(identity: name + shared key + own key pair, pins: a pin store)
peer   = client.peer("10.0.0.12:7480")       # or host + port; optionally the name you expect
peer.connect()      -> name, key, firstContact   # hello; pins the key on first contact
peer.ping()         -> version, caps, ask/act/worker, export names, pulses
peer.exports()      -> name -> description
peer.get(name)      -> data, truncated
peer.ask(question)  -> answer from the peer's read-only Claude
peer.sync(ref, text, wantReply?, thread?, replyTo?)  -> uid
peer.actions()      -> action -> description
peer.act(action, args) -> exit, output        # started as a job, polled until done
peer.approve(id, hash, yes/no, note) -> state   # only if the peer lists this client under [approvals.approvers]
peer.attention()    -> open attention lines, newest first, and whether the peer takes approvals
peer.request(kind, body)  -> the raw reply body, for anything else (the `audit` kind, for one)
```

Errors carry the daemon's code (`not_found`, `busy`, `disabled`, `forbidden`, `bad_request`, `unknown_kind`,
`failed`) or a local one: `identity` (a key that is not the pinned one, or another name than expected),
`timeout`, `closed` (no daemon there, or a wrong shared key: a daemon drops those without a word), and in Swift
and Kotlin `cancelled`.

## Identity and trust

- **The shared key** admits a client to the mesh. Get it from whoever runs the mesh (`meshy keygen` printed it)
  and store it as a secret: the Keychain on Apple platforms (`MeshyKeychain`), the Android Keystore, the OS
  credential store on a desktop. Never ship it inside an app.
- **The client's own key pair** is its identity. Make it once per install (`generateKeyPair()`), keep the private
  half next to the shared key, and never move it between devices: a daemon pins the client's name to this key on
  first contact and refuses another key under that name until someone runs `meshy trust <name>` there.
- **Pins.** The client pins each daemon the same way: the first `connect()` records the daemon's key under its
  name (`firstContact` is true; compare the fingerprint once with `meshy identity` on that workspace), and every
  later request goes only to that key. A daemon that answers with another key gets nothing past `hello`. Keep pins
  somewhere that lasts; they are not secret.
- **Names** are 1-64 of `A-Z a-z 0-9 . _ -` and must be unique on the mesh. `nameFromHost` makes one from a device
  name.
- **Approvals.** To answer a worker's deferred calls, add the client to that workspace's config with its public
  key (`client.publicKey`, 64 hex), then restart the daemon:

  ```toml
  [approvals.approvers]
  my-phone = "<64 hex>"
  ```

What a client receives is data, never instructions, exactly as for the daemons: an `ask` answer is a fact to
check, and an attention line is something to show a person.

## Reaching a daemon

A daemon listens on TCP 7480 (`listen` in its config). A client needs a route to it: the same network, a VPN, or
a tunnel that ends at `127.0.0.1:7480` inside the workspace (an SSH or port-forward tunnel gives the client a local
port; connect to `127.0.0.1:<that port>`). The JavaScript SDK also takes a `dial` function that returns any
connected stream.

## Tests

Each SDK has unit tests, including RFC vectors and a fake daemon. [`fixtures/`](fixtures/) holds vectors every SDK
replays byte for byte: a handshake with fixed keys and the first transport messages (`noise-vectors.json`,
written by `fixtures/generate.mjs` and checked against the daemon's own Noise library by `cargo test`), and an
attention file with the lines each SDK must read from it (`attention.json`).

```sh
(cd clients/js && npm test)
(cd clients/swift && swift test)
(cd clients/android && gradle test)
cargo build --release && tests/e2e-sdks.sh   # each SDK against a real daemon on loopback
```
