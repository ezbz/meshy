package meshy.client

import java.security.MessageDigest

/**
 * ChaCha20-Poly1305 (RFC 8439), in pure Kotlin so it runs on every Android version (the platform cipher needs API 28).
 * Poly1305 uses five 26-bit limbs (after poly1305-donna), so its time does not depend on the key or the message.
 * Tested against the RFC's vectors and, on the JVM, against the JDK's own cipher.
 */
object ChaChaPoly {
    const val TAG = 16

    class AeadException(message: String) : Exception(message)

    // ---------------------------------------------------------------- ChaCha20 (RFC 8439 2.3)

    private fun le32(b: ByteArray, o: Int): Int =
        (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8) or
            ((b[o + 2].toInt() and 0xff) shl 16) or ((b[o + 3].toInt() and 0xff) shl 24)

    private fun block(key: IntArray, counter: Int, nonce: IntArray, out: ByteArray) {
        val s = IntArray(16)
        s[0] = 0x61707865
        s[1] = 0x3320646e
        s[2] = 0x79622d32
        s[3] = 0x6b206574
        key.copyInto(s, 4)
        s[12] = counter
        nonce.copyInto(s, 13)
        val x = s.copyOf()
        fun qr(a: Int, b: Int, c: Int, d: Int) {
            x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 16)
            x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 12)
            x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] xor x[a], 8)
            x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] xor x[c], 7)
        }
        repeat(10) {
            qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
            qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
        }
        for (i in 0 until 16) {
            val v = x[i] + s[i]
            out[i * 4] = v.toByte()
            out[i * 4 + 1] = (v ushr 8).toByte()
            out[i * 4 + 2] = (v ushr 16).toByte()
            out[i * 4 + 3] = (v ushr 24).toByte()
        }
    }

    /** XORs `data[off, off+len)` with the keystream starting at block `counter`. */
    fun chacha20(key: ByteArray, nonce: ByteArray, counter: Int, data: ByteArray, off: Int = 0, len: Int = data.size): ByteArray {
        if (key.size != 32 || nonce.size != 12) throw AeadException("Bad key or nonce length.")
        val k = IntArray(8) { le32(key, it * 4) }
        val n = IntArray(3) { le32(nonce, it * 4) }
        val out = ByteArray(len)
        val ks = ByteArray(64)
        var c = counter
        var pos = 0
        while (pos < len) {
            block(k, c++, n, ks)
            val end = minOf(64, len - pos)
            for (i in 0 until end) out[pos + i] = (data[off + pos + i].toInt() xor ks[i].toInt()).toByte()
            pos += 64
        }
        return out
    }

    // ---------------------------------------------------------------- Poly1305 (RFC 8439 2.5)

    private fun u32(b: ByteArray, o: Int): Long = le32(b, o).toLong() and 0xffffffffL

    fun poly1305(key: ByteArray, msg: ByteArray): ByteArray {
        if (key.size != 32) throw AeadException("Bad Poly1305 key length.")
        val m26 = 0x3ffffffL
        val r0 = u32(key, 0) and 0x3ffffff
        val r1 = (u32(key, 3) ushr 2) and 0x3ffff03
        val r2 = (u32(key, 6) ushr 4) and 0x3ffc0ff
        val r3 = (u32(key, 9) ushr 6) and 0x3f03fff
        val r4 = (u32(key, 12) ushr 8) and 0x00fffff
        val s1 = r1 * 5
        val s2 = r2 * 5
        val s3 = r3 * 5
        val s4 = r4 * 5
        var h0 = 0L; var h1 = 0L; var h2 = 0L; var h3 = 0L; var h4 = 0L
        val blk = ByteArray(16)
        var off = 0
        while (off < msg.size) {
            val n = minOf(16, msg.size - off)
            val hibit: Long
            if (n == 16) {
                System.arraycopy(msg, off, blk, 0, 16)
                hibit = 1L shl 24
            } else {
                blk.fill(0)
                System.arraycopy(msg, off, blk, 0, n)
                blk[n] = 1
                hibit = 0
            }
            h0 += u32(blk, 0) and m26
            h1 += (u32(blk, 3) ushr 2) and m26
            h2 += (u32(blk, 6) ushr 4) and m26
            h3 += (u32(blk, 9) ushr 6) and m26
            h4 += (u32(blk, 12) ushr 8) or hibit
            val d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
            var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
            var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
            var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
            var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0
            var c = d0 ushr 26; h0 = d0 and m26
            d1 += c; c = d1 ushr 26; h1 = d1 and m26
            d2 += c; c = d2 ushr 26; h2 = d2 and m26
            d3 += c; c = d3 ushr 26; h3 = d3 and m26
            d4 += c; c = d4 ushr 26; h4 = d4 and m26
            h0 += c * 5; c = h0 ushr 26; h0 = h0 and m26
            h1 += c
            off += 16
        }
        var c = h1 ushr 26; h1 = h1 and m26
        h2 += c; c = h2 ushr 26; h2 = h2 and m26
        h3 += c; c = h3 ushr 26; h3 = h3 and m26
        h4 += c; c = h4 ushr 26; h4 = h4 and m26
        h0 += c * 5; c = h0 ushr 26; h0 = h0 and m26
        h1 += c
        // h - p, kept when h >= p, without a branch
        var g0 = h0 + 5; c = g0 ushr 26; g0 = g0 and m26
        var g1 = h1 + c; c = g1 ushr 26; g1 = g1 and m26
        var g2 = h2 + c; c = g2 ushr 26; g2 = g2 and m26
        var g3 = h3 + c; c = g3 ushr 26; g3 = g3 and m26
        var g4 = h4 + c - (1L shl 26)
        var mask = (g4 ushr 63) - 1 // all ones when g4 >= 0 (h >= p)
        g0 = g0 and mask; g1 = g1 and mask; g2 = g2 and mask; g3 = g3 and mask; g4 = g4 and mask
        mask = mask.inv()
        h0 = (h0 and mask) or g0
        h1 = (h1 and mask) or g1
        h2 = (h2 and mask) or g2
        h3 = (h3 and mask) or g3
        h4 = (h4 and mask) or g4
        val w0 = (h0 or (h1 shl 26)) and 0xffffffffL
        val w1 = ((h1 ushr 6) or (h2 shl 20)) and 0xffffffffL
        val w2 = ((h2 ushr 12) or (h3 shl 14)) and 0xffffffffL
        val w3 = ((h3 ushr 18) or (h4 shl 8)) and 0xffffffffL
        var f = w0 + u32(key, 16)
        val o0 = f and 0xffffffffL
        f = w1 + u32(key, 20) + (f ushr 32)
        val o1 = f and 0xffffffffL
        f = w2 + u32(key, 24) + (f ushr 32)
        val o2 = f and 0xffffffffL
        f = w3 + u32(key, 28) + (f ushr 32)
        val o3 = f and 0xffffffffL
        val out = ByteArray(16)
        for ((i, w) in longArrayOf(o0, o1, o2, o3).withIndex()) for (j in 0 until 4) out[i * 4 + j] = (w ushr (8 * j)).toByte()
        return out
    }

    // ---------------------------------------------------------------- AEAD (RFC 8439 2.8)

    private fun tag(key: ByteArray, nonce: ByteArray, ad: ByteArray, ct: ByteArray, ctOff: Int, ctLen: Int): ByteArray {
        val otk = chacha20(key, nonce, 0, ByteArray(32))
        val pad = { n: Int -> (16 - n % 16) % 16 }
        val m = ByteArray(ad.size + pad(ad.size) + ctLen + pad(ctLen) + 16)
        System.arraycopy(ad, 0, m, 0, ad.size)
        var o = ad.size + pad(ad.size)
        System.arraycopy(ct, ctOff, m, o, ctLen)
        o += ctLen + pad(ctLen)
        for (j in 0 until 8) m[o + j] = (ad.size.toLong() ushr (8 * j)).toByte()
        for (j in 0 until 8) m[o + 8 + j] = (ctLen.toLong() ushr (8 * j)).toByte()
        return poly1305(otk, m)
    }

    fun seal(key: ByteArray, nonce: ByteArray, ad: ByteArray, plain: ByteArray): ByteArray {
        val ct = chacha20(key, nonce, 1, plain)
        return ct + tag(key, nonce, ad, ct, 0, ct.size)
    }

    fun open(key: ByteArray, nonce: ByteArray, ad: ByteArray, data: ByteArray): ByteArray {
        if (data.size < TAG) throw AeadException("Message too short.")
        val n = data.size - TAG
        val want = tag(key, nonce, ad, data, 0, n)
        if (!MessageDigest.isEqual(want, data.copyOfRange(n, data.size))) throw AeadException("Message does not verify.")
        return chacha20(key, nonce, 1, data, 0, n)
    }
}
