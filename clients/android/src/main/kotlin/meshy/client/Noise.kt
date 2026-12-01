package meshy.client

import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Noise_XXpsk0_25519_ChaChaPoly_SHA256, the handshake meshy speaks:
 *
 *     -> psk, e
 *     <- e, ee, s, es
 *     -> s, se
 *
 * All three handshake payloads are empty, so the messages are 48, 96 and 64 bytes. A client is always the initiator;
 * the responder is here for tests and for the shared vectors (`clients/fixtures/noise-vectors.json`).
 */
object MeshyNoise {
    /** Fixed protocol constants: every daemon speaks exactly these bytes. */
    private val PROLOGUE = "meshy v1".toByteArray()
    private val PSK_LABEL = "meshy v1 noise psk".toByteArray()
    private val NAME = "Noise_XXpsk0_25519_ChaChaPoly_SHA256".toByteArray()
    const val TAG = 16
    private val EMPTY = ByteArray(0)

    class Failure(message: String) : Exception(message)

    /** An X25519 key pair, 32 raw bytes each. Keep the private key secret: it is the client's identity. */
    class KeyPair(val privateKey: ByteArray, val publicKey: ByteArray) {
        companion object {
            fun generate(): KeyPair = fromPrivate(X25519.newPrivateKey())

            fun fromPrivate(privateKey: ByteArray): KeyPair {
                if (privateKey.size != 32) throw Failure("A private key must be 32 bytes.")
                return KeyPair(privateKey.copyOf(), X25519.publicKey(privateKey))
            }
        }
    }

    internal fun sha256(vararg parts: ByteArray): ByteArray {
        val d = MessageDigest.getInstance("SHA-256")
        for (p in parts) d.update(p)
        return d.digest()
    }

    internal fun hmac(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        for (p in parts) m.update(p)
        return m.doFinal()
    }

    /** Noise's HKDF: two or three 32-byte outputs. */
    private fun hkdf(ck: ByteArray, ikm: ByteArray, n: Int): List<ByteArray> {
        val temp = hmac(ck, ikm)
        val o1 = hmac(temp, byteArrayOf(1))
        val o2 = hmac(temp, o1, byteArrayOf(2))
        return if (n == 2) listOf(o1, o2) else listOf(o1, o2, hmac(temp, o2, byteArrayOf(3)))
    }

    /** The PSK is derived from the shared key, so the key itself is never used by two primitives. */
    fun pskFromSharedKey(shared: ByteArray): ByteArray = hmac(shared, PSK_LABEL)

    private fun nonce(n: Long): ByteArray {
        val b = ByteArray(12)
        for (i in 0 until 8) b[4 + i] = (n ushr (8 * i)).toByte()
        return b
    }

    private fun seal(k: ByteArray, n: Long, ad: ByteArray, plain: ByteArray) = ChaChaPoly.seal(k, nonce(n), ad, plain)

    private fun open(k: ByteArray, n: Long, ad: ByteArray, data: ByteArray): ByteArray =
        try {
            ChaChaPoly.open(k, nonce(n), ad, data)
        } catch (e: ChaChaPoly.AeadException) {
            throw Failure(e.message ?: "Message does not verify.")
        }

    /** One direction of an established session. */
    class CipherState internal constructor(private val k: ByteArray) {
        private var n = 0L
        fun encrypt(plain: ByteArray): ByteArray = seal(k, n++, EMPTY, plain)
        fun decrypt(data: ByteArray): ByteArray = open(k, n++, EMPTY, data)
    }

    /** An established session; `remote` is the other side's static public key, proven by the handshake. */
    class Transport(val send: CipherState, val recv: CipherState, val remote: ByteArray)

    private class Symmetric {
        var h: ByteArray = if (NAME.size <= 32) NAME.copyOf(32) else sha256(NAME)
        var ck: ByteArray = h
        private var k: ByteArray? = null
        private var n = 0L

        init {
            mixHash(PROLOGUE)
        }

        fun mixHash(d: ByteArray) {
            h = sha256(h, d)
        }

        fun mixKey(ikm: ByteArray) {
            val o = hkdf(ck, ikm, 2)
            ck = o[0]; k = o[1]; n = 0
        }

        fun mixKeyAndHash(ikm: ByteArray) {
            val o = hkdf(ck, ikm, 3)
            ck = o[0]; mixHash(o[1]); k = o[2]; n = 0
        }

        fun encryptAndHash(plain: ByteArray): ByteArray {
            val out = k?.let { seal(it, n++, h, plain) } ?: plain
            mixHash(out)
            return out
        }

        fun decryptAndHash(data: ByteArray): ByteArray {
            val out = k?.let { open(it, n++, h, data) } ?: data
            mixHash(data)
            return out
        }

        fun split(): Pair<CipherState, CipherState> {
            val o = hkdf(ck, EMPTY, 2)
            return CipherState(o[0]) to CipherState(o[1])
        }
    }

    private fun dh(priv: ByteArray, pub: ByteArray) = X25519.sharedSecret(priv, pub)

    /** The caller's side. `first()` is message 1; `finish(m2)` gives message 3 and the session. */
    class Initiator(psk: ByteArray, private val s: KeyPair, ephemeral: KeyPair? = null) {
        private val ss = Symmetric()
        private val e: KeyPair

        init {
            if (psk.size != 32) throw Failure("The PSK must be 32 bytes.")
            ss.mixKeyAndHash(psk) // psk0: before anything else
            e = ephemeral ?: KeyPair.generate()
        }

        fun first(): ByteArray {
            ss.mixHash(e.publicKey)
            ss.mixKey(e.publicKey) // in a PSK handshake the ephemeral key is mixed into the key too
            return e.publicKey + ss.encryptAndHash(EMPTY)
        }

        fun finish(m2: ByteArray): Pair<ByteArray, Transport> {
            if (m2.size != 32 + 32 + TAG + TAG) throw Failure("Unexpected handshake reply.")
            val re = m2.copyOfRange(0, 32)
            ss.mixHash(re)
            ss.mixKey(re)
            ss.mixKey(dh(e.privateKey, re)) // ee
            val rs = ss.decryptAndHash(m2.copyOfRange(32, 80)) // s
            ss.mixKey(dh(e.privateKey, rs)) // es
            ss.decryptAndHash(m2.copyOfRange(80, m2.size))
            val sOut = ss.encryptAndHash(s.publicKey) // s
            ss.mixKey(dh(s.privateKey, re)) // se
            val message = sOut + ss.encryptAndHash(EMPTY)
            val (send, recv) = ss.split()
            return message to Transport(send, recv, rs)
        }
    }

    /** The daemon's side, for tests and fixtures. */
    class Responder(psk: ByteArray, private val s: KeyPair, ephemeral: KeyPair? = null) {
        private val ss = Symmetric()
        private val e: KeyPair
        private var re = EMPTY

        init {
            if (psk.size != 32) throw Failure("The PSK must be 32 bytes.")
            ss.mixKeyAndHash(psk)
            e = ephemeral ?: KeyPair.generate()
        }

        fun reply(m1: ByteArray): ByteArray {
            if (m1.size != 32 + TAG) throw Failure("Unexpected handshake message.")
            re = m1.copyOfRange(0, 32)
            ss.mixHash(re)
            ss.mixKey(re)
            ss.decryptAndHash(m1.copyOfRange(32, m1.size))
            ss.mixHash(e.publicKey)
            ss.mixKey(e.publicKey)
            ss.mixKey(dh(e.privateKey, re)) // ee
            val sOut = ss.encryptAndHash(s.publicKey) // s
            ss.mixKey(dh(s.privateKey, re)) // es
            return e.publicKey + sOut + ss.encryptAndHash(EMPTY)
        }

        fun finish(m3: ByteArray): Transport {
            if (m3.size != 32 + TAG + TAG) throw Failure("Unexpected handshake message.")
            val rs = ss.decryptAndHash(m3.copyOfRange(0, 48)) // s
            ss.mixKey(dh(e.privateKey, rs)) // se
            ss.decryptAndHash(m3.copyOfRange(48, m3.size))
            val (recv, send) = ss.split()
            return Transport(send, recv, rs)
        }
    }
}
