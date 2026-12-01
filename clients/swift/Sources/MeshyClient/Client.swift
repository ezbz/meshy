import Foundation

/// Who a client is on the mesh: its name, the mesh's shared key, and its own X25519 key pair.
public struct MeshyIdentity: Sendable {
    public let name: String
    /// The mesh's shared key, raw bytes (at least 32). See `MeshyWire.parseSharedKey`.
    public let sharedKey: Data
    public let keyPair: MeshyNoise.KeyPair

    public init(name: String, sharedKey: Data, keyPair: MeshyNoise.KeyPair) throws {
        guard MeshyWire.validName(name) else { throw MeshyWire.Failure(message: "Bad mesh name: use 1-64 of A-Z a-z 0-9 . _ -") }
        guard sharedKey.count >= 32 else { throw MeshyWire.Failure(message: "The shared key must be at least 32 bytes.") }
        self.name = name
        self.sharedKey = sharedKey
        self.keyPair = keyPair
    }

    /// Hex: what daemons pin, and what goes under a workspace's `[approvals.approvers]`.
    public var publicKey: String { MeshyWire.hex(keyPair.publicKey) }
}

/// The high-level client: an identity, a pin store, and one `MeshyPeer` per daemon address.
public final class MeshyClient: Sendable {
    public static let defaultPort = 7480
    /// The longest `text`, `question` or `note` a daemon keeps, in bytes.
    public static let textMax = 2000
    /// The longest `ref` a daemon keeps, in characters.
    public static let refMax = 200

    public let identity: MeshyIdentity
    public let pins: MeshyPinStore

    public init(identity: MeshyIdentity, pins: MeshyPinStore = MeshyMemoryPins()) {
        self.identity = identity
        self.pins = pins
    }

    /// A daemon at `host:port`. With `name`, the peer refuses a daemon answering under another name, and sends nothing
    /// before the key is known when that name is already pinned.
    public func peer(host: String, port: Int = MeshyClient.defaultPort, name: String? = nil) -> MeshyPeer {
        MeshyPeer(client: self, host: host, port: port, expected: name)
    }
}

/// What `connect()` learned about a daemon.
public struct MeshyContact: Equatable, Sendable {
    public let name: String
    /// The key the daemon proved, hex.
    public let pubkey: String
    /// The key was pinned just now: compare it once with `meshy identity` on that workspace.
    public let firstContact: Bool
    public let version: String?
}

/// `ping`'s answer.
public struct MeshyPing: Sendable {
    public let name: String
    public let version: String
    public let proto: Int
    public let caps: [String]
    public let ask: Bool
    public let act: Bool
    public let worker: Bool
    public let exports: [String]
    public let pulses: [String: MeshyAttention.Pulse]
}

/// One daemon. Its name is learned with a `hello` on first use (or given), its key pinned on first contact (trust on
/// first use), and every later request goes only to that key. Every call is async and cancellable: cancelling the task
/// ends the blocked socket at once.
public actor MeshyPeer {
    private let client: MeshyClient
    public nonisolated let host: String
    public nonisolated let port: Int
    private var expected: String?
    private var contact: MeshyContact?

    init(client: MeshyClient, host: String, port: Int, expected: String?) {
        self.client = client
        self.host = host
        self.port = port
        self.expected = expected
    }

    /// The daemon's name, once known (or as given).
    public var name: String? { expected }

    /// Learns who answers at this address and pins its key on first contact. Throws `identity` when the key is not the
    /// pinned one; nothing past `hello` is sent then.
    @discardableResult
    public func connect() async throws -> MeshyContact {
        if let contact { return contact }
        let pins = client.pins
        if let e = expected, let pinned = pins.pin(for: e) {
            let c = MeshyContact(name: e, pubkey: pinned, firstContact: false, version: nil)
            contact = c
            return c
        }
        let (me, host, port) = (client.identity, host, port)
        let hello = try await MeshyWire.run { cancel in
            try MeshyWire.request(host: host, port: port, me: me, to: "*", kind: "hello", cancel: cancel)
        }
        if let e = expected, hello.from != e {
            throw MeshyWire.Failure(message: "Expected \(e) but \(hello.from) answered. Nothing was sent.", code: "identity")
        }
        let pinned = pins.pin(for: hello.from)
        if let pinned, pinned != hello.pubkey {
            throw MeshyWire.Failure(
                message: "\(hello.from) answers with key \(hello.pubkey.prefix(16)) but \(pinned.prefix(16)) is pinned. Nothing was sent.",
                code: "identity")
        }
        if pinned == nil { pins.setPin(hello.pubkey, for: hello.from) }
        expected = hello.from
        let c = MeshyContact(name: hello.from, pubkey: hello.pubkey, firstContact: pinned == nil, version: hello.body["version"] as? String)
        contact = c
        return c
    }

    /// Any request kind, to the pinned key only. Returns the reply body; throws `MeshyWire.Failure` with the peer's code.
    public func request(_ kind: String, body: [String: Any] = [:], timeout: TimeInterval = 10) async throws -> [String: Any] {
        let c = try await connect()
        let (me, host, port) = (client.identity, host, port)
        let box = UncheckedBody(body)
        return try await MeshyWire.run { cancel in
            try MeshyWire.request(host: host, port: port, me: me, to: c.name, kind: kind, body: box.value, pinned: c.pubkey,
                                  timeout: timeout, cancel: cancel).body
        }
    }

    /// Version, capabilities, what is turned on, export names and pulses.
    public func ping() async throws -> MeshyPing {
        let b = try await request("ping")
        return MeshyPing(
            name: b["name"] as? String ?? (expected ?? ""),
            version: b["version"] as? String ?? "",
            proto: (b["proto"] as? NSNumber)?.intValue ?? 0,
            caps: (b["caps"] as? [Any])?.compactMap { $0 as? String } ?? [],
            ask: b["ask"] as? Bool ?? false,
            act: b["act"] as? Bool ?? false,
            worker: b["worker"] as? Bool ?? false,
            exports: (b["exports"] as? [Any])?.compactMap { $0 as? String } ?? [],
            pulses: MeshyAttention.pulses(b["pulses"]))
    }

    /// Export name -> description.
    public func exports() async throws -> [String: String] {
        let b = try await request("exports")
        return (b["exports"] as? [String: Any] ?? [:]).compactMapValues { $0 as? String }
    }

    /// A named export. Callers pass no arguments; the daemon serves only what it lists.
    public func get(_ name: String) async throws -> (data: String, truncated: Bool) {
        guard MeshyWire.validName(name) else { throw MeshyWire.Failure(message: "Bad export name.", code: "bad_request") }
        let b = try await request("get", body: ["name": name])
        return (b["data"] as? String ?? "", b["truncated"] as? Bool ?? false)
    }

    /// A question for the peer's read-only Claude. Can take a couple of minutes.
    public func ask(_ question: String, timeout: TimeInterval = 180) async throws -> String {
        let q = question.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { throw MeshyWire.Failure(message: "Empty question.", code: "bad_request") }
        guard q.utf8.count <= MeshyClient.textMax else {
            throw MeshyWire.Failure(message: "Keep the question under \(MeshyClient.textMax) bytes.", code: "bad_request")
        }
        let b = try await request("ask", body: ["question": q], timeout: timeout)
        return b["answer"] as? String ?? ""
    }

    /// A signal: a reference and one line of text, delivered now or not at all (a client never queues). `wantReply`
    /// asks the peer's worker to answer; `thread` and `replyTo` place it in a conversation. Returns its uid there.
    @discardableResult
    public func sync(ref: String = "", text: String, wantReply: Bool = false, thread: String? = nil, replyTo: String? = nil,
                     uid: String? = nil) async throws -> String {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty else { throw MeshyWire.Failure(message: "Empty text.", code: "bad_request") }
        guard t.utf8.count <= MeshyClient.textMax else {
            throw MeshyWire.Failure(message: "Keep the text under \(MeshyClient.textMax) bytes.", code: "bad_request")
        }
        guard ref.count <= MeshyClient.refMax else {
            throw MeshyWire.Failure(message: "Keep the reference under \(MeshyClient.refMax) characters.", code: "bad_request")
        }
        var body: [String: Any] = ["ref": ref, "text": t]
        if wantReply { body["want_reply"] = true }
        if let thread, !thread.isEmpty { body["thread"] = thread }
        if let replyTo, !replyTo.isEmpty { body["reply_to"] = replyTo }
        if let uid, !uid.isEmpty { body["uid"] = uid }
        let b = try await request("sync", body: body)
        return b["uid"] as? String ?? ""
    }

    /// Action name -> description, built-in and configured.
    public func actions() async throws -> [String: String] {
        let b = try await request("act", body: ["action": "list"])
        return (b["actions"] as? [String: Any] ?? [:]).compactMapValues { $0 as? String }
    }

    /// Runs an allowlisted action as a background job and waits for it. `act("claude", ["<skill>", "input"])` runs a
    /// skill there, read-only.
    public func act(_ action: String, args: [String] = [], poll: TimeInterval = 2, timeout: TimeInterval = 960) async throws
        -> MeshyWire.ActionResult {
        let c = try await connect()
        let (me, host, port) = (client.identity, host, port)
        return try await MeshyWire.run { cancel in
            try MeshyWire.runAction(host: host, port: port, me: me, to: c.name, action: action, args: args, pinned: c.pubkey,
                                    poll: poll, timeout: timeout, cancel: cancel)
        }
    }

    /// An answer to a deferred call of the peer's worker. The daemon takes it only from a name under its
    /// `[approvals.approvers]` with exactly this client's key, with the call's hash, once. Returns the approval's state.
    public func approve(id: String, hash: String, approve yes: Bool, note: String = "") async throws -> String {
        guard id.range(of: #"^[A-Za-z0-9_-]{1,64}$"#, options: .regularExpression) != nil,
              hash.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil else {
            throw MeshyWire.Failure(message: "Bad approval id or hash.", code: "bad_request")
        }
        let n = note.trimmingCharacters(in: .whitespacesAndNewlines)
        guard n.utf8.count <= MeshyClient.textMax else {
            throw MeshyWire.Failure(message: "Keep the note under \(MeshyClient.textMax) bytes.", code: "bad_request")
        }
        let b = try await request("approve", body: ["id": id, "hash": hash, "decision": yes ? "yes" : "no", "note": n])
        return b["state"] as? String ?? (yes ? "approved" : "rejected")
    }

    /// The open lines of the peer's attention export, newest first, and whether it takes approvals. A peer without the
    /// export has nothing to show; one whose file does not exist yet has an empty list.
    public func attention(export: String = "attention") async throws -> (items: [MeshyAttention.Item], approve: Bool, exported: Bool) {
        let p = try await ping()
        let approve = p.caps.contains("approve")
        guard p.exports.contains(export) else { return ([], approve, false) }
        var data = ""
        do {
            data = try await get(export).data
        } catch let e as MeshyWire.Failure where e.message.range(of: "no such file", options: .caseInsensitive) != nil {}
        return (MeshyAttention.open(data), approve, true)
    }
}

/// A JSON body crossing into the wire's queue. It is built and read on one side at a time, never shared.
private struct UncheckedBody: @unchecked Sendable {
    let value: [String: Any]
    init(_ v: [String: Any]) { value = v }
}
