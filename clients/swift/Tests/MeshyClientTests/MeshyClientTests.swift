import Darwin
import Foundation
import XCTest
@testable import MeshyClient

private func fixture(_ name: String) throws -> [String: Any] {
    // clients/swift/Tests/MeshyClientTests/<this file> -> clients/fixtures/<name>.json
    let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../../fixtures/\(name).json")
    return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
}

private func h(_ s: Any?) -> Data { MeshyWire.unhex(s as! String)! }

/// A minimal daemon on loopback: the responder side of the wire, answering each request with whatever `answer` builds
/// (nil: hang up). Runs until the test process ends.
private final class FakeDaemon: @unchecked Sendable {
    let port: Int
    let keys = MeshyNoise.KeyPair.generate()
    private let fd: Int32
    private let lock = NSLock()
    private var _seen: [[String: Any]] = []
    var seen: [[String: Any]] { lock.lock(); defer { lock.unlock() }; return _seen }

    init(name: String, shared: Data, answer: @escaping ([String: Any]) -> [String: Any]?) {
        let s = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        addr.sin_port = 0
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        listen(s, 16)
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &len) } }
        fd = s
        port = Int(UInt16(bigEndian: addr.sin_port))
        let (fd, keys) = (fd, keys)
        Thread.detachNewThread { [self] in
            while true {
                let c = accept(fd, nil, nil)
                guard c >= 0 else { return }
                Thread.detachNewThread { self.serve(c, name: name, shared: shared, keys: keys, answer: answer) }
            }
        }
    }

    private func readN(_ c: Int32, _ n: Int) -> Data? {
        var out = Data()
        var buf = [UInt8](repeating: 0, count: n)
        while out.count < n {
            let got = recv(c, &buf, n - out.count, 0)
            if got <= 0 { return nil }
            out.append(contentsOf: buf[0 ..< got])
        }
        return out
    }

    private func frame(_ c: Int32) -> Data? {
        guard let l = readN(c, 2) else { return nil }
        return readN(c, Int(l[0]) << 8 | Int(l[1]))
    }

    private func serve(_ c: Int32, name: String, shared: Data, keys: MeshyNoise.KeyPair, answer: ([String: Any]) -> [String: Any]?) {
        defer { close(c) }
        guard readN(c, 5) == MeshyWire.magic, let m1 = frame(c),
              let hs = try? MeshyNoise.Responder(psk: MeshyNoise.psk(fromSharedKey: shared), staticKey: keys),
              let m2 = try? hs.reply(m1) else { return }
        let f = MeshyWire.frame(m2)
        _ = f.withUnsafeBytes { send(c, $0.baseAddress!, f.count, 0) }
        guard let m3 = frame(c), let t = try? hs.finish(m3), let ct = frame(c), let pt = try? t.recv.decrypt(ct),
              let req = try? JSONSerialization.jsonObject(with: pt.dropFirst()) as? [String: Any] else { return }
        lock.lock(); _seen.append(req); lock.unlock()
        guard let a = answer(req) else { return }
        var reply: [String: Any] = ["v": 1, "id": "r1", "from": name, "to": req["from"]!, "ts": Int(Date().timeIntervalSince1970),
                                    "kind": "reply", "body": [String: Any](), "reply_to": req["id"]!]
        for (k, v) in a { reply[k] = v }
        guard let raw = try? JSONSerialization.data(withJSONObject: reply), let out = try? MeshyWire.seal(t, raw) else { return }
        _ = out.withUnsafeBytes { send(c, $0.baseAddress!, out.count, 0) }
    }
}

final class MeshyClientTests: XCTestCase {
    let shared = Data((0 ..< 32).map { UInt8($0) })

    func client(pins: MeshyPinStore = MeshyMemoryPins(), sharedKey: Data? = nil) throws -> MeshyClient {
        MeshyClient(identity: try MeshyIdentity(name: "swift-test", sharedKey: sharedKey ?? shared, keyPair: .generate()), pins: pins)
    }

    func testX25519PublicKeyOfRfc7748() throws {
        let kp = try MeshyNoise.KeyPair(privateKey: h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        XCTAssertEqual(MeshyWire.hex(kp.publicKey), "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    }

    func testSharedVectorsReplayByteForByte() throws {
        let v = try fixture("noise-vectors")
        let psk = MeshyNoise.psk(fromSharedKey: h(v["shared_key"]))
        XCTAssertEqual(MeshyWire.hex(psk), v["psk"] as? String)
        let i = try MeshyNoise.Initiator(psk: psk, staticKey: .init(privateKey: h(v["initiator_static"])),
                                         ephemeral: .init(privateKey: h(v["initiator_ephemeral"])))
        let r = try MeshyNoise.Responder(psk: psk, staticKey: .init(privateKey: h(v["responder_static"])),
                                         ephemeral: .init(privateKey: h(v["responder_ephemeral"])))
        XCTAssertEqual(MeshyWire.hex(try i.first()), v["m1"] as? String)
        XCTAssertEqual(MeshyWire.hex(try r.reply(h(v["m1"]))), v["m2"] as? String)
        let done = try i.finish(h(v["m2"]))
        XCTAssertEqual(MeshyWire.hex(done.message), v["m3"] as? String)
        let rt = try r.finish(h(v["m3"]))
        XCTAssertEqual(MeshyWire.hex(done.transport.remote), v["responder_public"] as? String)
        XCTAssertEqual(MeshyWire.hex(rt.remote), v["initiator_public"] as? String)
        XCTAssertEqual(MeshyWire.hex(try MeshyWire.seal(done.transport, Data((v["request"] as! String).utf8))), v["request_sealed"] as? String)
        XCTAssertEqual(MeshyWire.hex(try MeshyWire.seal(rt, Data((v["reply"] as! String).utf8))), v["reply_sealed"] as? String)
    }

    func testAWrongPskFailsAndAReplayedChunkFails() throws {
        let (a, b) = (MeshyNoise.KeyPair.generate(), MeshyNoise.KeyPair.generate())
        let psk = MeshyNoise.psk(fromSharedKey: shared)
        let i = try MeshyNoise.Initiator(psk: psk, staticKey: a)
        let r = try MeshyNoise.Responder(psk: psk, staticKey: b)
        let done = try i.finish(try r.reply(try i.first()))
        let rt = try r.finish(done.message)
        let c = try done.transport.send.encrypt(Data("one".utf8))
        XCTAssertEqual(try rt.recv.decrypt(c), Data("one".utf8))
        XCTAssertThrowsError(try rt.recv.decrypt(c))
        let wrong = try MeshyNoise.Responder(psk: MeshyNoise.psk(fromSharedKey: Data(repeating: 9, count: 32)), staticKey: b)
        XCTAssertThrowsError(try wrong.reply(try MeshyNoise.Initiator(psk: psk, staticKey: a).first()))
    }

    func testAttentionAndPulseFixture() throws {
        let f = try fixture("attention")
        let got = MeshyAttention.open(f["data"] as! String)
        let want = f["open"] as! [[String: Any]]
        XCTAssertEqual(got.map(\.id), want.map { $0["id"] as! String })
        for (g, w) in zip(got, want) {
            XCTAssertEqual(g.tier, w["tier"] as? String)
            XCTAssertEqual(g.thread, w["thread"] as? String)
            let wa = w["approval"] as? [String: Any]
            XCTAssertEqual(g.approval?.id, wa?["id"] as? String)
            XCTAssertEqual(g.approval?.call, wa?["call"] as? String)
        }
        let p = f["pulses"] as! [String: Any]
        let pulses = MeshyAttention.pulses(p["in"])
        XCTAssertEqual(pulses.keys.sorted(), p["parsed"] as? [String])
        XCTAssertEqual(MeshyAttention.problems(pulses, now: (p["now"] as! NSNumber).doubleValue), p["problems"] as? [String])
    }

    func testKeysAndNames() {
        XCTAssertNil(MeshyWire.parseSharedKey(String(repeating: "ab", count: 31)))
        XCTAssertEqual(MeshyWire.parseSharedKey(String(repeating: " AB", count: 32) + "\n")?.count, 32)
        XCTAssertEqual(MeshyWire.name(fromHost: "My iPhone.local", prefix: "app"), "app-my-iphone")
        XCTAssertEqual(MeshyAttention.plain("api: api: no approval"), "no approval")
    }

    func testFirstContactPinsAndEveryKindHasItsShape() async throws {
        let d = FakeDaemon(name: "api", shared: shared) { req in
            switch req["kind"] as? String {
            case "hello": return ["body": ["version": "1.0.0"]]
            case "ping": return ["body": ["proto": 1, "version": "1.0.0", "caps": ["approve"], "exports": ["attention"]]]
            case "sync": return ["body": ["ok": true, "uid": "u1"]]
            case "act": return ["body": ["job": "j1"]]
            case "job": return ["body": ["state": "done", "exit": 0, "output": "fine"]]
            case "get": return ["kind": "error", "body": ["error": "reading: No such file or directory", "code": "failed"]]
            case "ask": return ["kind": "error", "body": ["error": "ask is disabled on this workspace", "code": "disabled"]]
            default: return ["body": ["state": "approved"]]
            }
        }
        let pins = MeshyMemoryPins()
        let peer = try client(pins: pins).peer(host: "127.0.0.1", port: d.port)
        let c = try await peer.connect()
        XCTAssertEqual(c.name, "api")
        XCTAssertTrue(c.firstContact)
        XCTAssertEqual(pins.pin(for: "api"), MeshyWire.hex(d.keys.publicKey))
        let uid = try await peer.sync(ref: "PR-1", text: "look", wantReply: true, thread: "t")
        XCTAssertEqual(uid, "u1")
        let r = try await peer.act("status", poll: 0.05)
        XCTAssertEqual(r, MeshyWire.ActionResult(exit: 0, output: "fine"))
        let at = try await peer.attention()
        XCTAssertTrue(at.exported && at.approve && at.items.isEmpty)
        let state = try await peer.approve(id: "ap_1", hash: String(repeating: "ab", count: 32), approve: false, note: "not now")
        XCTAssertEqual(state, "approved")
        do { _ = try await peer.ask("hi?"); XCTFail("asked") } catch let e as MeshyWire.Failure { XCTAssertEqual(e.code, "disabled") }
        let kinds = d.seen.map { $0["kind"] as! String }
        XCTAssertEqual(kinds.first, "hello")
        let sync = d.seen.first { $0["kind"] as? String == "sync" }?["body"] as? [String: Any]
        XCTAssertEqual(sync?["want_reply"] as? Bool, true)
        XCTAssertNil((d.seen.first?["body"] as? [String: Any])?["port"], "a client never sends a port")
        let approve = d.seen.first { $0["kind"] as? String == "approve" }?["body"] as? [String: Any]
        XCTAssertEqual(approve?["decision"] as? String, "no")
    }

    func testAChangedKeyHearsNothingPastHello() async throws {
        let d = FakeDaemon(name: "api", shared: shared) { _ in ["body": [String: Any]()] }
        let pins = MeshyMemoryPins(["api": String(repeating: "cd", count: 32)])
        do {
            _ = try await client(pins: pins).peer(host: "127.0.0.1", port: d.port).ping()
            XCTFail("talked to a changed key")
        } catch let e as MeshyWire.Failure { XCTAssertEqual(e.code, "identity") }
        XCTAssertEqual(d.seen.map { $0["kind"] as! String }, ["hello"])
        do {
            _ = try await client(pins: pins).peer(host: "127.0.0.1", port: d.port, name: "api").ping()
            XCTFail("talked to a changed key")
        } catch let e as MeshyWire.Failure { XCTAssertEqual(e.code, "identity") }
        XCTAssertEqual(d.seen.count, 1)
    }

    func testAWrongSharedKeyIsAHangUp() async throws {
        let d = FakeDaemon(name: "api", shared: shared) { _ in ["body": [String: Any]()] }
        do {
            _ = try await client(sharedKey: Data(repeating: 7, count: 32)).peer(host: "127.0.0.1", port: d.port).connect()
            XCTFail("connected")
        } catch let e as MeshyWire.Failure { XCTAssertEqual(e.code, "closed") }
    }

    func testCancellingTheTaskEndsABlockedExchange() async throws {
        let d = FakeDaemon(name: "api", shared: shared) { _ in Thread.sleep(forTimeInterval: 5); return nil }
        let peer = try client().peer(host: "127.0.0.1", port: d.port)
        let t = Task { try await peer.connect() }
        try await Task.sleep(nanoseconds: 200_000_000)
        let started = Date()
        t.cancel()
        do { _ = try await t.value; XCTFail("finished") } catch let e as MeshyWire.Failure { XCTAssertEqual(e.code, "cancelled") }
        XCTAssertLessThan(Date().timeIntervalSince(started), 2)
    }
}
