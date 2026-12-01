import Foundation
import Security
#if canImport(Darwin)
import Darwin
#endif

/// The wire, caller's side: one request and one reply per connection. The magic line `MSH1\n`, three
/// handshake frames, then each message as JSON cut into encrypted chunks. A frame is a 2-byte big-endian length and
/// that many bytes; a chunk's first plaintext byte says whether more follow. A client never listens and sends no
/// `port`, so daemons list it as a caller that is never dialled.
///
/// The socket blocks (poll and recv, up to the exchange's deadline), so an exchange never runs on Swift's cooperative
/// pool: `run` gives it a thread of the wire's own queue and hands the result back through a continuation. Cancelling
/// the awaiting task, or the exchange's `Cancel`, shuts the socket down, which ends a blocked read at once.
public enum MeshyWire {
    static let magic = Data("MSH1\n".utf8)
    static let maxNoise = 65535
    static let chunk = maxNoise - MeshyNoise.tagLength - 1
    static let maxHandshake = 512
    public static let maxRequest = 64 * 1024
    public static let maxReply = 4 * 1024 * 1024
    static let clockSkew: TimeInterval = 120

    /// What every call throws: a message for a person and, when there is one, a code.
    public struct Failure: Error, LocalizedError, Equatable, Sendable {
        public let message: String
        /// The peer's code (`not_found`, `busy`, `disabled`, `forbidden`, `bad_request`, `unknown_kind`, `failed`), or a
        /// local one: `identity`, `timeout`, `closed`, `cancelled`.
        public var code: String?
        public var errorDescription: String? { message }
        public init(message: String, code: String? = nil) {
            self.message = message
            self.code = code
        }
    }

    /// What a cancelled exchange throws.
    public static let cancelled = Failure(message: "Cancelled.", code: "cancelled")

    /// Stops one exchange from another thread: the socket it is blocked on is shut down, and the wait between two polls
    /// of a job ends. Once cancelled it stays so; a request given a cancelled one does not connect.
    public final class Cancel: @unchecked Sendable {
        private let cond = NSCondition()
        private var cancelled = false
        private var socket: Socket?

        public init() {}

        public var isCancelled: Bool {
            cond.lock()
            defer { cond.unlock() }
            return cancelled
        }

        public func cancel() {
            cond.lock()
            cancelled = true
            let s = socket // held while it is shut down, so its descriptor is still its own
            cond.broadcast()
            cond.unlock()
            s?.shutdown()
        }

        func check() throws {
            if isCancelled { throw MeshyWire.cancelled }
        }

        fileprivate func attach(_ s: Socket) throws {
            cond.lock()
            defer { cond.unlock() }
            if cancelled { throw MeshyWire.cancelled }
            socket = s
        }

        fileprivate func detach() {
            cond.lock()
            socket = nil
            cond.unlock()
        }

        /// Blocks this thread for `seconds`, or until cancelled (then it throws).
        func sleep(_ seconds: TimeInterval) throws {
            let until = Date().addingTimeInterval(seconds)
            cond.lock()
            defer { cond.unlock() }
            while !cancelled, cond.wait(until: until) {}
            if cancelled { throw MeshyWire.cancelled }
        }
    }

    /// The threads blocking exchanges run on: a queue of the wire's own, never the cooperative pool.
    private static let queue = DispatchQueue(label: "meshy.client.wire", qos: .userInitiated, attributes: .concurrent)

    /// Runs blocking wire work on the wire's queue and awaits it. Cancelling the awaiting task cancels `cancel`; the
    /// work then throws `cancelled` as soon as its socket or its wait lets go.
    public static func run<T>(cancel: Cancel = Cancel(), _ work: @escaping (Cancel) throws -> T) async throws -> T {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (c: CheckedContinuation<T, Error>) in
                queue.async { c.resume(with: Result { try work(cancel) }) }
            }
        } onCancel: {
            cancel.cancel()
        }
    }

    /// The reply to one request.
    public struct Reply {
        public let from: String
        public let body: [String: Any]
        /// The static key the peer proved, hex.
        public let pubkey: String
    }

    public static func validName(_ s: String) -> Bool {
        s.range(of: "^[A-Za-z0-9._-]{1,64}$", options: .regularExpression) != nil
    }

    public static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    public static func unhex(_ s: String) -> Data? {
        let c = Array(s.utf8)
        guard c.count % 2 == 0 else { return nil }
        var out = Data(capacity: c.count / 2)
        var i = 0
        while i < c.count {
            guard let b = UInt8(String(decoding: c[i ..< i + 2], as: UTF8.self), radix: 16) else { return nil }
            out.append(b)
            i += 2
        }
        return out
    }

    /// The shared key as `meshy keygen` writes it: hex, at least 32 bytes. Spaces and line breaks are ignored.
    public static func parseSharedKey(_ raw: String) -> Data? {
        let s = raw.components(separatedBy: .whitespacesAndNewlines).joined().lowercased()
        guard s.count % 2 == 0, (64 ... 512).contains(s.count), s.allSatisfy({ $0.isHexDigit }) else { return nil }
        return unhex(s)
    }

    /// A mesh name made from a device or host name and a prefix: lower case, `[a-z0-9-]`, at most 64 characters.
    public static func name(fromHost host: String, prefix: String = "meshy") -> String {
        var h = host.lowercased()
        if h.hasSuffix(".local") { h = String(h.dropLast(6)) }
        h = h.replacingOccurrences(of: "[^a-z0-9-]+", with: "-", options: .regularExpression)
        h = h.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return String("\(prefix)-\(h.isEmpty ? "client" : h)".prefix(64))
    }

    static func frame(_ d: Data) -> Data {
        var out = Data([UInt8(d.count >> 8), UInt8(d.count & 0xFF)])
        out.append(d)
        return out
    }

    /// One message as encrypted chunks, ready to write.
    public static func seal(_ t: MeshyNoise.Transport, _ data: Data) throws -> Data {
        let d = Data(data)
        let chunks = max(1, (d.count + chunk - 1) / chunk)
        var out = Data()
        for i in 0 ..< chunks {
            let part = d.subdata(in: (i * chunk) ..< min((i + 1) * chunk, d.count))
            out.append(frame(try t.send.encrypt(Data([i + 1 < chunks ? 1 : 0]) + part)))
        }
        return out
    }

    // MARK: the socket

    /// A blocking TCP connection with one deadline for the whole exchange. Used on the wire's queue (`run`).
    final class Socket {
        private let fd: Int32
        private let deadline: Date
        private var buf = Data()

        init(host: String, port: Int, timeout: TimeInterval) throws {
            deadline = Date().addingTimeInterval(timeout)
            var hints = addrinfo()
            hints.ai_socktype = SOCK_STREAM
            hints.ai_family = AF_UNSPEC
            var res: UnsafeMutablePointer<addrinfo>?
            guard getaddrinfo(host, String(port), &hints, &res) == 0, let first = res else {
                throw Failure(message: "Could not resolve \(host).", code: "closed")
            }
            defer { freeaddrinfo(res) }
            var ai: UnsafeMutablePointer<addrinfo>? = first
            var lastFd: Int32 = -1
            while let a = ai {
                let s = Darwin.socket(a.pointee.ai_family, a.pointee.ai_socktype, a.pointee.ai_protocol)
                if s >= 0 {
                    if Socket.connect(s, a.pointee.ai_addr, a.pointee.ai_addrlen, until: deadline) {
                        lastFd = s
                        break
                    }
                    Darwin.close(s)
                }
                ai = a.pointee.ai_next
            }
            guard lastFd >= 0 else { throw Failure(message: "Could not connect to \(host):\(port).", code: "closed") }
            fd = lastFd
            var on: Int32 = 1
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, socklen_t(MemoryLayout<Int32>.size))
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        }

        /// A connect that gives up at the deadline: non-blocking, then poll for writability.
        private static func connect(_ s: Int32, _ addr: UnsafeMutablePointer<sockaddr>?, _ len: socklen_t, until: Date) -> Bool {
            let flags = fcntl(s, F_GETFL, 0)
            _ = fcntl(s, F_SETFL, flags | O_NONBLOCK)
            defer { _ = fcntl(s, F_SETFL, flags) }
            if Darwin.connect(s, addr, len) == 0 { return true }
            guard errno == EINPROGRESS else { return false }
            let left = until.timeIntervalSinceNow
            guard left > 0 else { return false }
            var p = pollfd(fd: s, events: Int16(POLLOUT), revents: 0)
            guard poll(&p, 1, Int32(min(left, 60) * 1000)) == 1 else { return false }
            var err: Int32 = 0
            var l = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &l)
            return err == 0
        }

        deinit { Darwin.close(fd) }

        /// Ends the connection from another thread: a blocked poll or recv returns, and later reads and writes fail.
        /// The descriptor itself is closed only when the socket goes away.
        func shutdown() { Darwin.shutdown(fd, SHUT_RDWR) }

        func write(_ d: Data) throws {
            let data = Data(d)
            var sent = 0
            while sent < data.count {
                let n = data.withUnsafeBytes { Darwin.send(fd, $0.baseAddress!.advanced(by: sent), data.count - sent, 0) }
                guard n > 0 else { throw Failure(message: "The peer closed the connection.", code: "closed") }
                sent += n
            }
        }

        func read(_ n: Int) throws -> Data {
            var tmp = [UInt8](repeating: 0, count: 16 * 1024)
            while buf.count < n {
                let left = deadline.timeIntervalSinceNow
                guard left > 0 else { throw Failure(message: "The peer did not answer in time.", code: "timeout") }
                var p = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let r = poll(&p, 1, Int32(min(left, 30) * 1000))
                if r == 0 { continue }
                let got = recv(fd, &tmp, tmp.count, 0)
                guard got > 0 else { throw Failure(message: "The peer closed the connection.", code: "closed") }
                buf.append(contentsOf: tmp[0 ..< got])
            }
            let out = buf.prefix(n)
            buf = Data(buf.dropFirst(n))
            return Data(out)
        }

        func frame(max: Int) throws -> Data {
            let l = try read(2)
            let n = Int(l[l.startIndex]) << 8 | Int(l[l.startIndex + 1])
            guard n <= max else { throw Failure(message: "A frame of \(n) bytes is over the limit.") }
            return try read(n)
        }

        func message(_ t: MeshyNoise.Transport, max: Int) throws -> Data {
            var out = Data()
            while true {
                let pt = try t.recv.decrypt(try frame(max: maxNoise))
                guard let flag = pt.first else { throw Failure(message: "Empty chunk.") }
                out.append(pt.dropFirst())
                guard out.count <= max else { throw Failure(message: "The reply is too large.") }
                if flag == 0 { return out }
                guard flag == 1 else { throw Failure(message: "Bad chunk.") }
            }
        }
    }

    // MARK: a request

    /// One request to the daemon at `host:port`, blocking. A peer whose key is not `pinned` never sees it. With a
    /// `cancel`, the exchange can be stopped from another thread; it then throws `cancelled`.
    public static func request(host: String, port: Int, me: MeshyIdentity, to: String, kind: String, body: [String: Any] = [:],
                               pinned: String? = nil, timeout: TimeInterval = 10, cancel: Cancel? = nil,
                               now: () -> Date = Date.init) throws -> Reply {
        do {
            return try exchange(host: host, port: port, me: me, to: to, kind: kind, body: body, pinned: pinned, timeout: timeout,
                                cancel: cancel, now: now)
        } catch {
            // a socket shut down under a read looks like the peer hanging up: say what really happened
            if cancel?.isCancelled == true { throw cancelled }
            throw error
        }
    }

    private static func exchange(host: String, port: Int, me: MeshyIdentity, to: String, kind: String, body: [String: Any],
                                 pinned: String?, timeout: TimeInterval, cancel: Cancel?, now: () -> Date) throws -> Reply {
        guard validName(me.name) else { throw Failure(message: "Bad mesh name.") }
        guard to == "*" || validName(to) else { throw Failure(message: "Bad peer name.") }
        try cancel?.check()
        let s = try Socket(host: host, port: port, timeout: timeout)
        try cancel?.attach(s)
        defer { cancel?.detach() }
        do {
            let hs = try MeshyNoise.Initiator(psk: MeshyNoise.psk(fromSharedKey: me.sharedKey), staticKey: me.keyPair)
            try s.write(magic + frame(try hs.first()))
            let m2: Data
            do { m2 = try s.frame(max: maxHandshake) } catch let e as Failure where e.code == "closed" {
                throw Failure(message: "The peer hung up during the handshake. Is the shared key right?", code: "closed")
            }
            let (message, transport) = try hs.finish(m2)
            let pubkey = hex(transport.remote)
            if let pinned, pinned != pubkey {
                throw Failure(message: "\(to) presented key \(pubkey.prefix(16)) but \(pinned.prefix(16)) is pinned. Not sent.", code: "identity")
            }
            var id = Data(count: 12)
            _ = id.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!) }
            let reqId = hex(id)
            let ts = Int(now().timeIntervalSince1970)
            let req: [String: Any] = ["v": 1, "id": reqId, "from": me.name, "to": to, "ts": ts, "kind": kind, "body": body]
            let raw = try JSONSerialization.data(withJSONObject: req)
            guard raw.count <= maxRequest else { throw Failure(message: "The request is too large.") }
            try s.write(frame(message) + (try seal(transport, raw)))
            guard let r = (try? JSONSerialization.jsonObject(with: try s.message(transport, max: maxReply))) as? [String: Any] else {
                throw Failure(message: "Bad reply.")
            }
            guard (r["v"] as? NSNumber)?.intValue == 1 else { throw Failure(message: "The peer speaks another protocol version.") }
            guard let rts = (r["ts"] as? NSNumber)?.doubleValue, abs(now().timeIntervalSince1970 - rts) <= clockSkew else {
                throw Failure(message: "The peer's clock and this one differ by more than two minutes.")
            }
            guard let from = r["from"] as? String, validName(from), let rk = r["kind"] as? String else { throw Failure(message: "Bad reply.") }
            guard r["reply_to"] as? String == reqId, r["to"] as? String == me.name, to == "*" || from == to else {
                throw Failure(message: "The reply does not match the request.")
            }
            let rb = r["body"] as? [String: Any] ?? [:]
            if rk == "error" {
                throw Failure(message: "\(from): \(rb["error"] as? String ?? "error")", code: rb["code"] as? String)
            }
            return Reply(from: from, body: rb, pubkey: pubkey)
        } catch let e as MeshyNoise.Failure {
            throw Failure(message: "Handshake failed: \(e.message)", code: "identity")
        }
    }

    public struct ActionResult: Equatable, Sendable {
        public let exit: Int
        public let output: String
    }

    /// Runs an action the way `meshy act` does: started as a background job, then polled with `job` until it is done.
    public static func runAction(host: String, port: Int, me: MeshyIdentity, to: String, action: String, args: [String] = [],
                                 pinned: String? = nil, poll: TimeInterval = 2, timeout: TimeInterval = 960,
                                 cancel: Cancel? = nil, now: @escaping () -> Date = Date.init) throws -> ActionResult {
        let deadline = Date().addingTimeInterval(timeout)
        let started = try request(host: host, port: port, me: me, to: to, kind: "act",
                                  body: ["action": action, "args": args], pinned: pinned, cancel: cancel, now: now)
        guard let job = started.body["job"] as? String, validName(job) else { throw Failure(message: "\(to) did not start a job.") }
        while true {
            guard Date() < deadline else { throw Failure(message: "\(action) on \(to) did not finish in time.", code: "timeout") }
            if let cancel { try cancel.sleep(poll) } else { Thread.sleep(forTimeInterval: poll) }
            let r = try request(host: host, port: port, me: me, to: to, kind: "job", body: ["job": job], pinned: pinned,
                                cancel: cancel, now: now)
            if r.body["state"] as? String == "done" {
                return ActionResult(exit: (r.body["exit"] as? NSNumber)?.intValue ?? -1, output: (r.body["output"] as? String) ?? "")
            }
        }
    }
}
