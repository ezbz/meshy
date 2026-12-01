package meshy.client

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.DataInputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.spec.NamedParameterSpec
import java.security.spec.XECPrivateKeySpec
import java.security.spec.XECPublicKeySpec
import java.math.BigInteger
import java.util.Collections
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

private fun h(s: Any?): ByteArray = MeshyWire.unhex(s as String)!!

/** The vectors every SDK shares, from clients/fixtures (the tests run from clients/android). */
@Suppress("UNCHECKED_CAST")
private fun fixture(name: String): Map<String, Any?> {
    val f = listOf(File("../fixtures/$name.json"), File("clients/fixtures/$name.json")).first { it.exists() }
    return Json.parse(f.readText()) as Map<String, Any?>
}

/** A minimal daemon on loopback: the responder side of the wire, answering each request with whatever `answer` builds. */
private class FakeDaemon(val name: String, val shared: ByteArray, val answer: (Map<String, Any?>) -> Map<String, Any?>?) {
    val keys = MeshyNoise.KeyPair.generate()
    private val server = ServerSocket(0, 16, InetAddress.getLoopbackAddress())
    val port = server.localPort
    val seen: MutableList<Map<String, Any?>> = Collections.synchronizedList(ArrayList())

    init {
        thread(isDaemon = true) {
            while (true) {
                val c = try { server.accept() } catch (_: Exception) { return@thread }
                thread(isDaemon = true) { c.use { serve(it) } }
            }
        }
    }

    @Suppress("UNCHECKED_CAST")
    private fun serve(c: java.net.Socket) {
        try {
            val input = DataInputStream(c.getInputStream())
            val out = c.getOutputStream()
            fun frame(): ByteArray = ByteArray(input.readUnsignedShort()).also { input.readFully(it) }
            val magic = ByteArray(5).also { input.readFully(it) }
            if (String(magic) != "MSH1\n") return
            val hs = MeshyNoise.Responder(MeshyNoise.pskFromSharedKey(shared), keys)
            val m2 = hs.reply(frame())
            out.write(byteArrayOf((m2.size ushr 8).toByte(), m2.size.toByte()) + m2)
            val t = hs.finish(frame())
            val pt = t.recv.decrypt(frame())
            val req = Json.parse(String(pt, 1, pt.size - 1)) as Map<String, Any?>
            seen.add(req)
            val a = answer(req) ?: return
            val reply = linkedMapOf<String, Any?>("v" to 1, "id" to "r1", "from" to name, "to" to req["from"],
                "ts" to System.currentTimeMillis() / 1000, "kind" to "reply", "body" to emptyMap<String, Any?>(), "reply_to" to req["id"])
            reply.putAll(a)
            out.write(MeshyWire.seal(t, Json.write(reply).toByteArray()))
            out.flush()
        } catch (_: Exception) {
        }
    }
}

class MeshyClientTest {
    private val shared = ByteArray(32) { it.toByte() }

    private fun client(pins: PinStore = MemoryPins(), key: ByteArray = shared) =
        MeshyClient(MeshyIdentity("kotlin-test", key, MeshyNoise.KeyPair.generate()), pins)

    @Test
    fun x25519MatchesRfc7748() {
        val pub = X25519.publicKey(h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", MeshyWire.hex(pub))
        // RFC 7748 5.2, the first scalar multiplication vector
        val out = X25519.scalarMult(
            h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"))
        assertEquals("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", MeshyWire.hex(out))
        // RFC 7748 5.2, 1000 iterations of k, u = X25519(k, u), k
        var k = ByteArray(32).also { it[0] = 9 }
        var u = k.copyOf()
        repeat(1000) { val r = X25519.scalarMult(k, u); u = k; k = r }
        assertEquals("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", MeshyWire.hex(k))
        assertThrows(MeshyNoise.Failure::class.java) { X25519.sharedSecret(X25519.newPrivateKey(), ByteArray(32)) }
    }

    @Test
    fun x25519AgreesWithTheJdk() {
        val kf = KeyFactory.getInstance("XDH")
        val r = SecureRandom()
        repeat(20) {
            val a = X25519.newPrivateKey()
            val b = X25519.newPrivateKey()
            val ka = KeyAgreement.getInstance("X25519")
            ka.init(kf.generatePrivate(XECPrivateKeySpec(NamedParameterSpec.X25519, a)))
            val pb = X25519.publicKey(b)
            val u = BigInteger(1, pb.reversedArray())
            ka.doPhase(kf.generatePublic(XECPublicKeySpec(NamedParameterSpec.X25519, u)), true)
            assertArrayEquals(ka.generateSecret(), X25519.sharedSecret(a, pb))
            r.nextInt()
        }
    }

    @Test
    fun chachaPolyMatchesRfc8439AndTheJdk() {
        val pk = h("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
        assertEquals("a8061dc1305136c6c22b8baf0c0127a9", MeshyWire.hex(ChaChaPoly.poly1305(pk, "Cryptographic Forum Research Group".toByteArray())))
        val key = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
        val nonce = h("070000004041424344454647")
        val ad = h("50515253c0c1c2c3c4c5c6c7")
        val plain = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".toByteArray()
        val sealed = ChaChaPoly.seal(key, nonce, ad, plain)
        assertEquals("1ae10b594f09e26a7e902ecbd0600691", MeshyWire.hex(sealed.copyOfRange(sealed.size - 16, sealed.size)))
        assertArrayEquals(plain, ChaChaPoly.open(key, nonce, ad, sealed))
        sealed[3] = (sealed[3].toInt() xor 1).toByte()
        assertThrows(ChaChaPoly.AeadException::class.java) { ChaChaPoly.open(key, nonce, ad, sealed) }
        val r = SecureRandom()
        for (n in listOf(0, 1, 15, 16, 17, 63, 64, 65, 255, 1000, 70000)) {
            val k = ByteArray(32).also { r.nextBytes(it) }
            val iv = ByteArray(12).also { r.nextBytes(it) }
            val a = ByteArray(n % 40).also { r.nextBytes(it) }
            val p = ByteArray(n).also { r.nextBytes(it) }
            val c = Cipher.getInstance("ChaCha20-Poly1305")
            c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "ChaCha20"), IvParameterSpec(iv))
            c.updateAAD(a)
            assertArrayEquals(c.doFinal(p), ChaChaPoly.seal(k, iv, a, p), "length $n")
        }
    }

    @Test
    fun sharedVectorsReplayByteForByte() {
        val v = fixture("noise-vectors")
        val psk = MeshyNoise.pskFromSharedKey(h(v["shared_key"]))
        assertEquals(v["psk"], MeshyWire.hex(psk))
        val i = MeshyNoise.Initiator(psk, MeshyNoise.KeyPair.fromPrivate(h(v["initiator_static"])),
            MeshyNoise.KeyPair.fromPrivate(h(v["initiator_ephemeral"])))
        val r = MeshyNoise.Responder(psk, MeshyNoise.KeyPair.fromPrivate(h(v["responder_static"])),
            MeshyNoise.KeyPair.fromPrivate(h(v["responder_ephemeral"])))
        assertEquals(v["m1"], MeshyWire.hex(i.first()))
        assertEquals(v["m2"], MeshyWire.hex(r.reply(h(v["m1"]))))
        val (m3, it) = i.finish(h(v["m2"]))
        assertEquals(v["m3"], MeshyWire.hex(m3))
        val rt = r.finish(h(v["m3"]))
        assertEquals(v["responder_public"], MeshyWire.hex(it.remote))
        assertEquals(v["initiator_public"], MeshyWire.hex(rt.remote))
        assertEquals(v["request_sealed"], MeshyWire.hex(MeshyWire.seal(it, (v["request"] as String).toByteArray())))
        assertEquals(v["reply_sealed"], MeshyWire.hex(MeshyWire.seal(rt, (v["reply"] as String).toByteArray())))
    }

    @Test
    @Suppress("UNCHECKED_CAST")
    fun attentionAndPulseFixture() {
        val f = fixture("attention")
        val got = MeshyAttention.open(f["data"] as String)
        val want = f["open"] as List<Map<String, Any?>>
        assertEquals(want.map { it["id"] }, got.map { it.id })
        for ((g, w) in got.zip(want)) {
            assertEquals(w["tier"], g.tier)
            assertEquals(w["thread"], g.thread)
            val wa = w["approval"] as Map<String, Any?>?
            assertEquals(wa?.get("id"), g.approval?.id)
            assertEquals(wa?.get("call"), g.approval?.call)
        }
        val p = f["pulses"] as Map<String, Any?>
        val pulses = MeshyAttention.pulses(p["in"])
        assertEquals(p["parsed"], pulses.keys.sorted())
        assertEquals(p["problems"], MeshyAttention.problems(pulses, (p["now"] as Number).toDouble()))
    }

    @Test
    fun jsonRoundTrips() {
        val s = """{"a":[1,2.5,-3e2,true,false,null],"b":"q\"\\\né😀","c":{}}"""
        val v = Json.parse(s) as Map<*, *>
        assertEquals(listOf(1L, 2.5, -300.0, true, false, null), v["a"])
        assertEquals("q\"\\\né😀", v["b"])
        assertEquals(v, Json.parse(Json.write(v)))
        assertThrows(Json.ParseException::class.java) { Json.parse("{\"a\":1") }
        assertThrows(Json.ParseException::class.java) { Json.parse("[1] x") }
    }

    @Test
    fun keysNamesAndFilePins() {
        assertNull(MeshyWire.parseSharedKey("ab".repeat(31)))
        assertEquals(32, MeshyWire.parseSharedKey(" AB".repeat(32) + "\n")?.size)
        assertEquals("app-pixel-8", MeshyWire.nameFromHost("Pixel 8", "app"))
        assertEquals("no approval", MeshyAttention.plain("api: api: no approval"))
        val f = File(Files.createTempDirectory("meshy-pins").toFile(), "sub/pins.json")
        FilePins(f).setPin("api", "cd".repeat(32))
        assertEquals("cd".repeat(32), FilePins(f).pin("api"))
    }

    @Test
    fun firstContactPinsAndEveryKindHasItsShape() {
        val d = FakeDaemon("api", shared) { req ->
            when (req["kind"]) {
                "hello" -> mapOf("body" to mapOf("version" to "1.0.0"))
                "ping" -> mapOf("body" to mapOf("proto" to 1, "version" to "1.0.0", "caps" to listOf("approve"), "exports" to listOf("attention")))
                "sync" -> mapOf("body" to mapOf("ok" to true, "uid" to "u1"))
                "act" -> mapOf("body" to mapOf("job" to "j1"))
                "job" -> mapOf("body" to mapOf("state" to "done", "exit" to 0, "output" to "fine"))
                "get" -> mapOf("kind" to "error", "body" to mapOf("error" to "reading: No such file or directory", "code" to "failed"))
                "ask" -> mapOf("kind" to "error", "body" to mapOf("error" to "ask is disabled on this workspace", "code" to "disabled"))
                else -> mapOf("body" to mapOf("state" to "approved"))
            }
        }
        val pins = MemoryPins()
        val peer = client(pins).peer("127.0.0.1", d.port)
        val c = peer.connect()
        assertEquals("api", c.name)
        assertTrue(c.firstContact)
        assertEquals(MeshyWire.hex(d.keys.publicKey), pins.pin("api"))
        assertEquals("u1", peer.sync("PR-1", "look", wantReply = true, thread = "t"))
        assertEquals(MeshyWire.ActionResult(0, "fine"), peer.act("status", pollMs = 20))
        val at = peer.attention()
        assertTrue(at.exported && at.approve && at.items.isEmpty())
        assertEquals("approved", peer.approve("ap_1", "ab".repeat(32), approve = false, note = "not now"))
        assertEquals("disabled", assertThrows(MeshyException::class.java) { peer.ask("hi?") }.code)
        assertEquals("hello", d.seen.first()["kind"])
        assertNull((d.seen.first()["body"] as Map<*, *>)["port"], "a client never sends a port")
        assertEquals(true, (d.seen.first { it["kind"] == "sync" }["body"] as Map<*, *>)["want_reply"])
        assertEquals("no", (d.seen.first { it["kind"] == "approve" }["body"] as Map<*, *>)["decision"])
        assertEquals("bad_request", assertThrows(MeshyException::class.java) { peer.sync(text = "x".repeat(2001)) }.code)
    }

    @Test
    fun aChangedKeyHearsNothingPastHello() {
        val d = FakeDaemon("api", shared) { mapOf("body" to emptyMap<String, Any?>()) }
        val pins = MemoryPins(mapOf("api" to "cd".repeat(32)))
        assertEquals("identity", assertThrows(MeshyException::class.java) { client(pins).peer("127.0.0.1", d.port).ping() }.code)
        assertEquals(listOf("hello"), d.seen.map { it["kind"] })
        assertEquals("identity", assertThrows(MeshyException::class.java) { client(pins).peer("127.0.0.1", d.port, "api").ping() }.code)
        assertEquals(1, d.seen.size)
    }

    @Test
    fun aWrongSharedKeyIsAHangUpAndCancelEndsABlockedCall() {
        val d = FakeDaemon("api", shared) { Thread.sleep(5000); null }
        assertEquals("closed", assertThrows(MeshyException::class.java) { client(key = ByteArray(32) { 7 }).peer("127.0.0.1", d.port).connect() }.code)
        val cancel = MeshyWire.Cancel()
        thread { Thread.sleep(200); cancel.cancel() }
        val t0 = System.currentTimeMillis()
        assertEquals("cancelled", assertThrows(MeshyException::class.java) { client().peer("127.0.0.1", d.port).connect(cancel) }.code)
        assertTrue(System.currentTimeMillis() - t0 < 2000)
        assertFalse(!cancel.isCancelled)
    }
}
