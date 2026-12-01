import Foundation

/// A workspace's attention file, as its `attention` export serves it: JSON lines written by the daemon (and by any
/// other tool that appends to the same file). Each line has `id, ts, type, of, text`, and may carry `workspace, tier,
/// key, thread, deliver_after`. An approval is `type: mesh-approval` with `approval` (its id), `hash`, `tool` and
/// `input`. A `type: resolved` line with `of: <id>` closes an earlier line (answered, expired, fixed).
public enum MeshyAttention {
    public struct Approval: Equatable, Sendable {
        public let id: String
        public let hash: String
        public let tool: String
        /// The deferred call in one line: a Bash command as it is, anything else as JSON.
        public let call: String
    }

    public struct Item: Identifiable, Equatable, Sendable {
        public let id: String
        /// Unix seconds.
        public let ts: Double
        public let type: String
        public let text: String
        /// `interrupt` or `digest` (lines without a tier count as interrupts).
        public let tier: String
        public let thread: String?
        public let approval: Approval?
    }

    public struct Pulse: Equatable, Sendable {
        /// Unix seconds of the last beat.
        public let last: Double
        /// Seconds between beats; 0: no schedule.
        public let every: Double
        public let ok: Bool
        public let note: String?
    }

    /// The open lines, newest first: every line no later `resolved` line closes, without `silent` ones.
    public static func open(_ data: String) -> [Item] {
        let lines: [[String: Any]] = data.split(separator: "\n").compactMap { raw in
            guard let d = raw.data(using: .utf8) else { return nil }
            return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
        }
        let closed = Set(lines.filter { $0["type"] as? String == "resolved" }.compactMap { $0["of"] as? String })
        var out: [Item] = []
        for l in lines {
            guard let id = l["id"] as? String, !id.isEmpty, !closed.contains(id) else { continue }
            let type = l["type"] as? String ?? ""
            if type == "resolved" { continue }
            let raw = l["tier"] as? String ?? ""
            let tier = raw == "digest" || raw == "silent" ? raw : "interrupt"
            if tier == "silent" { continue }
            var approval: Approval?
            if type == "mesh-approval", let a = l["approval"] as? String, let h = l["hash"] as? String,
               a.range(of: #"^[A-Za-z0-9_-]{1,64}$"#, options: .regularExpression) != nil,
               h.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil {
                let tool = l["tool"] as? String ?? ""
                approval = Approval(id: a, hash: h, tool: tool, call: callText(tool, l["input"]))
            }
            let thread = (l["thread"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            out.append(Item(id: id, ts: (l["ts"] as? NSNumber)?.doubleValue ?? 0, type: type, text: l["text"] as? String ?? "",
                            tier: tier, thread: thread, approval: approval))
        }
        return out.sorted { $0.ts > $1.ts }
    }

    /// The deferred call in one line: a Bash command as it is, anything else as JSON (keys sorted).
    public static func callText(_ tool: String, _ input: Any?) -> String {
        if tool == "Bash", let cmd = (input as? [String: Any])?["command"] as? String { return cmd }
        guard let input, JSONSerialization.isValidJSONObject(input),
              let d = try? JSONSerialization.data(withJSONObject: input, options: [.sortedKeys, .withoutEscapingSlashes]) else { return "" }
        return String(decoding: d, as: UTF8.self)
    }

    /// `pulses` from a ping reply; anything malformed is left out.
    public static func pulses(_ v: Any?) -> [String: Pulse] {
        var out: [String: Pulse] = [:]
        for (name, p) in v as? [String: Any] ?? [:] {
            guard let r = p as? [String: Any], let last = (r["last"] as? NSNumber)?.doubleValue else { continue }
            let note = (r["note"] as? String).flatMap { $0.isEmpty ? nil : $0 }
            out[name] = Pulse(last: last, every: (r["every"] as? NSNumber)?.doubleValue ?? 0, ok: r["ok"] as? Bool ?? true, note: note)
        }
        return out
    }

    /// Late: no beat within `every` plus half of it (at least 60 s), as the daemon's watcher decides.
    public static func late(_ p: Pulse, now: Double) -> Bool {
        p.every > 0 && now > p.last + p.every + max((p.every / 2).rounded(.down), 60)
    }

    /// Pulses that need a look, as "name: why", sorted by name.
    public static func problems(_ pulses: [String: Pulse], now: Double) -> [String] {
        pulses.keys.sorted().compactMap { n in
            let p = pulses[n]!
            if !p.ok { return "\(n): failed\(p.note.map { " (\($0))" } ?? "")" }
            return late(p, now: now) ? "\(n): late" : nil
        }
    }

    /// A peer's error as a person should read it: without the `name: name: ` prefixes (the client's, then the daemon's).
    public static func plain(_ message: String) -> String {
        message.replacingOccurrences(of: #"^(?:[A-Za-z0-9._-]+: )+"#, with: "", options: .regularExpression)
    }
}
