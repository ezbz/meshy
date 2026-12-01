import Foundation

/// Where a client keeps the keys it pinned: peer name -> public key (hex). Pins are not secrets, but losing them
/// re-opens trust on first use, so keep them somewhere that lasts.
public protocol MeshyPinStore: AnyObject, Sendable {
    func pin(for name: String) -> String?
    func setPin(_ key: String, for name: String)
}

/// Pins that live as long as the object.
public final class MeshyMemoryPins: MeshyPinStore, @unchecked Sendable {
    private let lock = NSLock()
    private var pins: [String: String]

    public init(_ initial: [String: String] = [:]) { pins = initial }

    public func pin(for name: String) -> String? {
        lock.lock()
        defer { lock.unlock() }
        return pins[name]
    }

    public func setPin(_ key: String, for name: String) {
        lock.lock()
        pins[name] = key
        lock.unlock()
    }

    public func remove(_ name: String) {
        lock.lock()
        pins[name] = nil
        lock.unlock()
    }

    public var all: [String: String] {
        lock.lock()
        defer { lock.unlock() }
        return pins
    }
}

/// Pins in `UserDefaults`, as one JSON object under `key`.
public final class MeshyDefaultsPins: MeshyPinStore, @unchecked Sendable {
    private let defaults: UserDefaults
    private let key: String
    private let lock = NSLock()

    public init(defaults: UserDefaults = .standard, key: String = "meshy.pins") {
        self.defaults = defaults
        self.key = key
    }

    public var all: [String: String] {
        guard let s = defaults.string(forKey: key), let v = try? JSONDecoder().decode([String: String].self, from: Data(s.utf8)) else { return [:] }
        return v
    }

    public func pin(for name: String) -> String? { all[name] }

    public func setPin(_ key: String, for name: String) {
        lock.lock()
        defer { lock.unlock() }
        var p = all
        p[name] = key
        if let d = try? JSONEncoder().encode(p) { defaults.set(String(decoding: d, as: UTF8.self), forKey: self.key) }
    }

    public func remove(_ name: String) {
        lock.lock()
        defer { lock.unlock() }
        var p = all
        p[name] = nil
        if let d = try? JSONEncoder().encode(p) { defaults.set(String(decoding: d, as: UTF8.self), forKey: key) }
    }
}
