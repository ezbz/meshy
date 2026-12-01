# MeshyClient (Swift)

A meshy client for iOS 15+, macOS 12+, tvOS 15+ and visionOS, as a Swift package. No dependencies: CryptoKit
provides X25519, ChaCha20-Poly1305, SHA-256 and HMAC.

See [the overview](../README.md) for identity, pins and approvals.

## Add it

The package lives in `clients/swift`, not at the repository's root, so Swift Package Manager can't take it from
this repository's URL. Use a clone or a git submodule and add the folder as a local package: in Xcode, **Add
Package Dependencies… → Add Local…**, or in `Package.swift`:

```swift
.package(path: "path/to/meshy/clients/swift")   // then .product(name: "MeshyClient", package: "MeshyClient")
```

## Use

```swift
import MeshyClient

let keychain = MeshyKeychain(service: "com.example.myapp.meshy")
keychain.setSharedKey(pastedKey)                 // hex, as `meshy keygen` printed it; returns false if it is not a key
guard let identity = try keychain.identity(name: MeshyWire.name(fromHost: deviceName, prefix: "phone")) else { return }

let client = MeshyClient(identity: identity, pins: MeshyDefaultsPins())
let api = client.peer(host: "10.0.0.12")        // port 7480 by default

let c = try await api.connect()
if c.firstContact { print("pinned \(c.name) \(c.pubkey.prefix(16)); compare with `meshy identity` there") }

try await api.sync(ref: "PR #412", text: "the auth contract changed; re-read openapi.yaml")
let answer = try await api.ask("Which env var turns on the new rate limiter?")
let head = try await api.get("git-head").data
let result = try await api.act("status")

let attention = try await api.attention()
for item in attention.items { if let a = item.approval, attention.approve { print(item.text, a.call) } }
// _ = try await api.approve(id: a.id, hash: a.hash, approve: true)
```

`MeshyPeer` is an actor; every call is `async`. The socket work runs on a queue of its own, never on Swift's
cooperative pool, and cancelling the awaiting task closes the socket at once (the call throws `cancelled`).
`client.peer(host:port:name:)` with a `name` refuses a daemon answering under another name.

Errors are `MeshyWire.Failure` with a `code` (see the overview); `MeshyAttention.plain(message)` strips the name
prefixes for display.

- `MeshyKeychain(service:)` keeps the shared key and the identity's private key in the Keychain (this device only,
  after first unlock). `keyPair()` makes the identity the first time.
- Pin stores: `MeshyMemoryPins`, `MeshyDefaultsPins` (`UserDefaults`), or your own `MeshyPinStore`.
- Attention helpers: `MeshyAttention.open`, `pulses`, `late`, `problems`, `callText`.
- Lower level: `MeshyWire.request(...)` and `MeshyWire.runAction(...)` (blocking; wrap in `MeshyWire.run`).

Peers are reached by host and port. Behind a tunnel, connect to its local end (`127.0.0.1:<port>`).

## Test

```sh
swift test                                 # RFC vector, shared fixtures, a fake daemon, cancellation
swift run meshy-swift-smoke                # every kind against a daemon; see Sources/MeshySmoke for its environment
```
