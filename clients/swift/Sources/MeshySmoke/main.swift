// A walk through every request kind against a running daemon, one line per step (`ok <step> ...` or
// `FAIL <step> ...`). tests/e2e-sdks.sh runs it; it doubles as a usage example.
//
// Environment: MESHY_SMOKE_ADDR (host:port), MESHY_SMOKE_KEY (shared key, hex), MESHY_SMOKE_NAME (this client's
// name), MESHY_SMOKE_PRIVATE (this client's private key, hex), MESHY_SMOKE_REF (the sync's ref).
import Foundation
import MeshyClient

let env = ProcessInfo.processInfo.environment
func need(_ k: String) -> String {
    guard let v = env[k], !v.isEmpty else { FileHandle.standardError.write(Data("set \(k)\n".utf8)); exit(2) }
    return v
}
let addr = need("MESHY_SMOKE_ADDR").split(separator: ":")
let host = String(addr[0]), port = Int(addr[1]) ?? MeshyClient.defaultPort
var failed = false
func say(_ ok: Bool, _ step: String, _ detail: String) {
    print("\(ok ? "ok" : "FAIL") \(step) \(detail)")
    if !ok { failed = true }
}
func code(_ e: Error) -> String { (e as? MeshyWire.Failure)?.code ?? "?" }

let identity = try MeshyIdentity(name: need("MESHY_SMOKE_NAME"), sharedKey: MeshyWire.parseSharedKey(need("MESHY_SMOKE_KEY"))!,
                                 keyPair: MeshyNoise.KeyPair(privateKey: MeshyWire.unhex(need("MESHY_SMOKE_PRIVATE"))!))
let client = MeshyClient(identity: identity)
let peer = client.peer(host: host, port: port)

do {
    let c = try await peer.connect()
    say(c.firstContact, "connect", "\(c.name) \(c.pubkey.prefix(16))")
    let p = try await peer.ping()
    say(p.proto == 1 && !p.version.isEmpty, "ping", "\(p.version) exports=\(p.exports.sorted().joined(separator: ","))")
    let x = try await peer.exports()
    say(x["small"] != nil, "exports", x.keys.sorted().joined(separator: ","))
    let g = try await peer.get("small")
    say(g.data.contains("hello from"), "get", g.data.trimmingCharacters(in: .whitespacesAndNewlines))
    let uid = try await peer.sync(ref: need("MESHY_SMOKE_REF"), text: "from the swift sdk", wantReply: false, thread: "sdk-thread")
    say(!uid.isEmpty, "sync", uid)
    let a = try await peer.actions()
    say(a["hello"] != nil && a["status"] != nil, "actions", "\(a.count)")
    let r = try await peer.act("hello", poll: 0.3, timeout: 30)
    say(r.exit == 0, "act", "exit=\(r.exit) \(r.output.trimmingCharacters(in: .whitespacesAndNewlines))")
    do {
        _ = try await peer.ask("anything?")
        say(false, "ask", "answered while disabled")
    } catch { say(code(error) == "disabled", "ask", code(error)) }
    do {
        _ = try await peer.approve(id: "nosuch", hash: String(repeating: "ab", count: 32), approve: true)
        say(false, "approve", "accepted a made-up approval")
    } catch { say(code(error) == "bad_request", "approve", "\(code(error)) \(MeshyAttention.plain(error.localizedDescription))") }
    let at = try await peer.attention()
    say(at.exported && at.approve, "attention", "items=\(at.items.count)")
    // A pin store that holds another key for this name: nothing past hello may go out.
    let wrong = MeshyClient(identity: identity, pins: MeshyMemoryPins([c.name: String(repeating: "00", count: 32)]))
    do {
        _ = try await wrong.peer(host: host, port: port).ping()
        say(false, "pinning", "talked to a key that is not the pinned one")
    } catch { say(code(error) == "identity", "pinning", code(error)) }
} catch {
    say(false, "error", "\(code(error)) \(error.localizedDescription)")
}
exit(failed ? 1 : 0)
