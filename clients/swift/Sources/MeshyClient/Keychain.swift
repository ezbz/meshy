import Foundation
import Security

/// The client's two secrets in the Keychain: the mesh's shared key and this device's private identity key. Stored for
/// this device only, readable after the first unlock; never logged. Pass your own `service` so apps don't share items.
public final class MeshyKeychain: @unchecked Sendable {
    private let service: String

    public init(service: String) { self.service = service }

    private func read(_ account: String) -> Data? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data, !d.isEmpty else { return nil }
        return d
    }

    private func write(_ account: String, _ value: Data) -> Bool {
        delete(account)
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, kSecValueData as String: value,
        ]
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess
    }

    private func delete(_ account: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(q as CFDictionary)
    }

    public var hasSharedKey: Bool { read("shared-key") != nil }

    /// Stores the shared key as `meshy keygen` printed it. Returns false when it is not a key or the Keychain refused.
    @discardableResult
    public func setSharedKey(_ raw: String) -> Bool {
        guard let k = MeshyWire.parseSharedKey(raw) else { return false }
        return write("shared-key", k)
    }

    public func removeSharedKey() { delete("shared-key") }

    /// This device's identity, made and stored the first time. Removing the shared key keeps it.
    public func keyPair() throws -> MeshyNoise.KeyPair {
        if let d = read("identity") { return try MeshyNoise.KeyPair(privateKey: d) }
        let kp = MeshyNoise.KeyPair.generate()
        guard write("identity", kp.privateKey) else { throw MeshyWire.Failure(message: "The Keychain refused the identity key.") }
        return kp
    }

    /// Who this device is on the mesh; nil until a shared key is stored.
    public func identity(name: String) throws -> MeshyIdentity? {
        guard let shared = read("shared-key") else { return nil }
        return try MeshyIdentity(name: name, sharedKey: shared, keyPair: keyPair())
    }
}
