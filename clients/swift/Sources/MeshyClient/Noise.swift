import CryptoKit
import Foundation

/// Noise_XXpsk0_25519_ChaChaPoly_SHA256, the handshake meshy speaks, on CryptoKit (X25519, ChaChaPoly, SHA-256, HMAC):
///
///     -> psk, e
///     <- e, ee, s, es
///     -> s, se
///
/// All three handshake payloads are empty, so the messages are 48, 96 and 64 bytes. A client is always the initiator;
/// the responder is here for tests and for the shared vectors (`clients/fixtures/noise-vectors.json`).
public enum MeshyNoise {
    /// Fixed protocol constants: every daemon speaks exactly these bytes.
    static let prologue = Data("meshy v1".utf8)
    static let pskLabel = Data("meshy v1 noise psk".utf8)
    static let protocolName = Data("Noise_XXpsk0_25519_ChaChaPoly_SHA256".utf8)
    static let tagLength = 16

    public struct Failure: Error, LocalizedError, Equatable {
        public let message: String
        public var errorDescription: String? { message }
    }

    /// An X25519 key pair, 32 raw bytes each.
    public struct KeyPair: Sendable, Equatable {
        public let privateKey: Data
        public let publicKey: Data

        public static func generate() -> KeyPair {
            let k = Curve25519.KeyAgreement.PrivateKey()
            return KeyPair(privateKey: k.rawRepresentation, publicKey: k.publicKey.rawRepresentation)
        }

        init(privateKey: Data, publicKey: Data) {
            self.privateKey = privateKey
            self.publicKey = publicKey
        }

        /// The pair of a stored private key.
        public init(privateKey: Data) throws {
            guard privateKey.count == 32, let k = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: privateKey) else {
                throw Failure(message: "A private key must be 32 bytes.")
            }
            self.init(privateKey: privateKey, publicKey: k.publicKey.rawRepresentation)
        }
    }

    /// The PSK is derived from the shared key, so the key itself is never used by two primitives.
    public static func psk(fromSharedKey shared: Data) -> Data {
        hmac(shared, pskLabel)
    }

    // MARK: primitives

    static func sha256(_ parts: Data...) -> Data {
        var h = SHA256()
        for p in parts { h.update(data: p) }
        return Data(h.finalize())
    }

    static func hmac(_ key: Data, _ parts: Data...) -> Data {
        var h = HMAC<SHA256>(key: SymmetricKey(data: key))
        for p in parts { h.update(data: p) }
        return Data(h.finalize())
    }

    /// Noise's HKDF: two or three 32-byte outputs.
    static func hkdf(_ ck: Data, _ ikm: Data, _ n: Int) -> [Data] {
        let temp = hmac(ck, ikm)
        let o1 = hmac(temp, Data([1]))
        let o2 = hmac(temp, o1, Data([2]))
        return n == 2 ? [o1, o2] : [o1, o2, hmac(temp, o2, Data([3]))]
    }

    static func dh(_ priv: Data, _ pub: Data) throws -> Data {
        guard let k = try? Curve25519.KeyAgreement.PrivateKey(rawRepresentation: priv),
              let p = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: pub),
              let s = try? k.sharedSecretFromKeyAgreement(with: p) else { throw Failure(message: "Bad public key.") }
        let out = s.withUnsafeBytes { Data($0) }
        if out.allSatisfy({ $0 == 0 }) { throw Failure(message: "Bad public key.") }
        return out
    }

    static func nonce(_ n: UInt64) -> ChaChaPoly.Nonce {
        var b = Data(count: 4)
        withUnsafeBytes(of: n.littleEndian) { b.append(contentsOf: $0) }
        return try! ChaChaPoly.Nonce(data: b) // 12 bytes, always valid
    }

    static func seal(_ k: Data, _ n: UInt64, _ ad: Data, _ plain: Data) throws -> Data {
        let box = try ChaChaPoly.seal(plain, using: SymmetricKey(data: k), nonce: nonce(n), authenticating: ad)
        return box.ciphertext + box.tag
    }

    static func open(_ k: Data, _ n: UInt64, _ ad: Data, _ data: Data) throws -> Data {
        guard data.count >= tagLength else { throw Failure(message: "Message too short.") }
        let d = Data(data)
        do {
            let box = try ChaChaPoly.SealedBox(nonce: nonce(n), ciphertext: d.prefix(d.count - tagLength), tag: d.suffix(tagLength))
            return try ChaChaPoly.open(box, using: SymmetricKey(data: k), authenticating: ad)
        } catch {
            throw Failure(message: "Message does not verify.")
        }
    }

    /// One direction of an established session.
    public final class CipherState {
        private let k: Data
        private var n: UInt64 = 0
        init(_ k: Data) { self.k = k }
        public func encrypt(_ plain: Data) throws -> Data {
            defer { n += 1 }
            return try seal(k, n, Data(), plain)
        }
        public func decrypt(_ data: Data) throws -> Data {
            defer { n += 1 }
            return try open(k, n, Data(), data)
        }
    }

    public struct Transport {
        public let send: CipherState
        public let recv: CipherState
        /// The other side's static public key, proven by the handshake.
        public let remote: Data
    }

    final class Symmetric {
        var h: Data
        var ck: Data
        private var k: Data?
        private var n: UInt64 = 0

        init() {
            h = protocolName.count <= 32 ? protocolName + Data(count: 32 - protocolName.count) : sha256(protocolName)
            ck = h
            mixHash(prologue)
        }
        func mixHash(_ d: Data) { h = sha256(h, d) }
        func mixKey(_ ikm: Data) {
            let o = hkdf(ck, ikm, 2)
            ck = o[0]; k = o[1]; n = 0
        }
        func mixKeyAndHash(_ ikm: Data) {
            let o = hkdf(ck, ikm, 3)
            ck = o[0]; mixHash(o[1]); k = o[2]; n = 0
        }
        func encryptAndHash(_ plain: Data) throws -> Data {
            var out = plain
            if let k { out = try seal(k, n, h, plain); n += 1 }
            mixHash(out)
            return out
        }
        func decryptAndHash(_ data: Data) throws -> Data {
            var out = data
            if let k { out = try open(k, n, h, data); n += 1 }
            mixHash(data)
            return out
        }
        func split() -> (CipherState, CipherState) {
            let o = hkdf(ck, Data(), 2)
            return (CipherState(o[0]), CipherState(o[1]))
        }
    }

    /// The caller's side. `first()` is message 1; `finish(m2)` gives message 3 and the session.
    public final class Initiator {
        private let ss = Symmetric()
        private let e: KeyPair
        private let s: KeyPair

        /// `ephemeral` is for tests and fixtures only.
        public init(psk: Data, staticKey: KeyPair, ephemeral: KeyPair? = nil) throws {
            guard psk.count == 32 else { throw Failure(message: "The PSK must be 32 bytes.") }
            ss.mixKeyAndHash(psk)
            e = ephemeral ?? KeyPair.generate()
            s = staticKey
        }

        public func first() throws -> Data {
            ss.mixHash(e.publicKey)
            ss.mixKey(e.publicKey) // in a PSK handshake the ephemeral key is mixed into the key too
            return e.publicKey + (try ss.encryptAndHash(Data()))
        }

        public func finish(_ m2: Data) throws -> (message: Data, transport: Transport) {
            let m = Data(m2)
            guard m.count == 32 + 32 + tagLength + tagLength else { throw Failure(message: "Unexpected handshake reply.") }
            let re = m.prefix(32)
            ss.mixHash(re)
            ss.mixKey(re)
            ss.mixKey(try dh(e.privateKey, re)) // ee
            let rs = try ss.decryptAndHash(m.subdata(in: 32 ..< 80)) // s
            ss.mixKey(try dh(e.privateKey, rs)) // es
            _ = try ss.decryptAndHash(m.subdata(in: 80 ..< m.count))
            let sOut = try ss.encryptAndHash(s.publicKey) // s
            ss.mixKey(try dh(s.privateKey, re)) // se
            let message = sOut + (try ss.encryptAndHash(Data()))
            let (send, recv) = ss.split()
            return (message, Transport(send: send, recv: recv, remote: rs))
        }
    }

    /// The daemon's side, for tests and fixtures.
    public final class Responder {
        private let ss = Symmetric()
        private let e: KeyPair
        private let s: KeyPair
        private var re = Data()

        public init(psk: Data, staticKey: KeyPair, ephemeral: KeyPair? = nil) throws {
            guard psk.count == 32 else { throw Failure(message: "The PSK must be 32 bytes.") }
            ss.mixKeyAndHash(psk)
            e = ephemeral ?? KeyPair.generate()
            s = staticKey
        }

        public func reply(_ m1: Data) throws -> Data {
            let m = Data(m1)
            guard m.count == 32 + tagLength else { throw Failure(message: "Unexpected handshake message.") }
            re = m.prefix(32)
            ss.mixHash(re)
            ss.mixKey(re)
            _ = try ss.decryptAndHash(m.suffix(tagLength))
            ss.mixHash(e.publicKey)
            ss.mixKey(e.publicKey)
            ss.mixKey(try dh(e.privateKey, re)) // ee
            let sOut = try ss.encryptAndHash(s.publicKey) // s
            ss.mixKey(try dh(s.privateKey, re)) // es
            return e.publicKey + sOut + (try ss.encryptAndHash(Data()))
        }

        public func finish(_ m3: Data) throws -> Transport {
            let m = Data(m3)
            guard m.count == 32 + tagLength + tagLength else { throw Failure(message: "Unexpected handshake message.") }
            let rs = try ss.decryptAndHash(m.prefix(48)) // s
            ss.mixKey(try dh(e.privateKey, rs)) // se
            _ = try ss.decryptAndHash(m.suffix(tagLength))
            let (recv, send) = ss.split()
            return Transport(send: send, recv: recv, remote: rs)
        }
    }
}
