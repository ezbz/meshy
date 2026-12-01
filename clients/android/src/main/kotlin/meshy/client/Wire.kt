package meshy.client

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/** What every call throws: a message for a person and, when there is one, a code. */
class MeshyException(
    message: String,
    /**
     * The peer's code (`not_found`, `busy`, `disabled`, `forbidden`, `bad_request`, `unknown_kind`, `failed`), or a
     * local one: `identity`, `timeout`, `closed`, `cancelled`.
     */
    val code: String? = null,
) : Exception(message)

/** Who a client is on the mesh: its name, the mesh's shared key, and its own X25519 key pair. */
class MeshyIdentity(val name: String, val sharedKey: ByteArray, val keyPair: MeshyNoise.KeyPair) {
    init {
        if (!MeshyWire.validName(name)) throw MeshyException("Bad mesh name: use 1-64 of A-Z a-z 0-9 . _ -")
        if (sharedKey.size < 32) throw MeshyException("The shared key must be at least 32 bytes.")
    }

    /** Hex: what daemons pin, and what goes under a workspace's `[approvals.approvers]`. */
    val publicKey: String get() = MeshyWire.hex(keyPair.publicKey)
}

/**
 * The wire, caller's side: one request and one reply per connection. The magic line `MSH1\n`, three
 * handshake frames, then each message as JSON cut into encrypted chunks. A frame is a 2-byte big-endian length and that
 * many bytes; a chunk's first plaintext byte says whether more follow. A client never listens and sends no `port`, so
 * daemons list it as a caller that is never dialled.
 *
 * Every call blocks: run it off the main thread (on Android, `withContext(Dispatchers.IO)` or an executor). A [Cancel]
 * stops an exchange from another thread by closing its socket.
 */
object MeshyWire {
    private val MAGIC = "MSH1\n".toByteArray()
    private const val MAX_NOISE = 65535
    private const val CHUNK = MAX_NOISE - MeshyNoise.TAG - 1
    private const val MAX_HANDSHAKE = 512
    const val MAX_REQUEST = 64 * 1024
    const val MAX_REPLY = 4 * 1024 * 1024
    private const val CLOCK_SKEW_SECS = 120L
    private val NAME = Regex("^[A-Za-z0-9._-]{1,64}$")
    private val random = SecureRandom()

    fun validName(s: String?): Boolean = s != null && NAME.matches(s)

    fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it.toInt() and 0xff) }

    fun unhex(s: String): ByteArray? {
        if (s.length % 2 != 0) return null
        val out = ByteArray(s.length / 2)
        for (i in out.indices) out[i] = (s.substring(2 * i, 2 * i + 2).toIntOrNull(16) ?: return null).toByte()
        return out
    }

    /** The shared key as `meshy keygen` writes it: hex, at least 32 bytes. Spaces and line breaks are ignored. */
    fun parseSharedKey(raw: String): ByteArray? {
        val s = raw.filterNot { it.isWhitespace() }.lowercase()
        if (s.length % 2 != 0 || s.length !in 64..512 || !s.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return unhex(s)
    }

    /** A mesh name made from a device or host name and a prefix: lower case, `[a-z0-9-]`, at most 64 characters. */
    fun nameFromHost(host: String, prefix: String = "meshy"): String {
        val h = host.lowercase().removeSuffix(".local").replace(Regex("[^a-z0-9-]+"), "-").trim('-')
        return "$prefix-${h.ifEmpty { "client" }}".take(64)
    }

    /** Stops one exchange from another thread. Once cancelled it stays so; a request given a cancelled one does not connect. */
    class Cancel {
        private val lock = ReentrantLock()
        private val woken = lock.newCondition()
        private var cancelled = false
        private var socket: Socket? = null

        val isCancelled: Boolean get() = lock.withLock { cancelled }

        fun cancel() {
            val s = lock.withLock {
                cancelled = true
                woken.signalAll()
                socket
            }
            try {
                s?.close()
            } catch (_: IOException) {
            }
        }

        internal fun attach(s: Socket) = lock.withLock {
            if (cancelled) throw CANCELLED
            socket = s
        }

        internal fun detach() = lock.withLock { socket = null }

        /** Waits `ms`, or until cancelled (then it throws). */
        internal fun sleep(ms: Long) = lock.withLock {
            var left = TimeUnit.MILLISECONDS.toNanos(ms)
            while (!cancelled && left > 0) left = woken.awaitNanos(left)
            if (cancelled) throw CANCELLED
        }
    }

    private val CANCELLED get() = MeshyException("Cancelled.", "cancelled")

    private fun frame(d: ByteArray): ByteArray = byteArrayOf((d.size ushr 8).toByte(), d.size.toByte()) + d

    /** One message as encrypted chunks, ready to write. */
    fun seal(t: MeshyNoise.Transport, data: ByteArray): ByteArray {
        val chunks = maxOf(1, (data.size + CHUNK - 1) / CHUNK)
        val out = java.io.ByteArrayOutputStream()
        for (i in 0 until chunks) {
            val part = data.copyOfRange(i * CHUNK, minOf((i + 1) * CHUNK, data.size))
            out.write(frame(t.send.encrypt(byteArrayOf(if (i + 1 < chunks) 1 else 0) + part)))
        }
        return out.toByteArray()
    }

    /** Reads against one deadline for the whole exchange. */
    private class Reader(private val socket: Socket, private val deadline: Long) {
        private val input: InputStream = socket.getInputStream()

        fun bytes(n: Int): ByteArray {
            val out = ByteArray(n)
            var got = 0
            while (got < n) {
                val left = deadline - System.currentTimeMillis()
                if (left <= 0) throw MeshyException("The peer did not answer in time.", "timeout")
                socket.soTimeout = left.coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
                val r = try {
                    input.read(out, got, n - got)
                } catch (_: SocketTimeoutException) {
                    throw MeshyException("The peer did not answer in time.", "timeout")
                } catch (e: IOException) {
                    throw MeshyException("The peer closed the connection.", "closed")
                }
                if (r < 0) throw MeshyException("The peer closed the connection.", "closed")
                got += r
            }
            return out
        }

        fun frame(max: Int): ByteArray {
            val l = bytes(2)
            val n = ((l[0].toInt() and 0xff) shl 8) or (l[1].toInt() and 0xff)
            if (n > max) throw MeshyException("A frame of $n bytes is over the limit.")
            return bytes(n)
        }

        fun message(t: MeshyNoise.Transport, max: Int): ByteArray {
            val out = java.io.ByteArrayOutputStream()
            while (true) {
                val pt = t.recv.decrypt(frame(MAX_NOISE))
                if (pt.isEmpty()) throw MeshyException("Empty chunk.")
                out.write(pt, 1, pt.size - 1)
                if (out.size() > max) throw MeshyException("The reply is too large.")
                when (pt[0].toInt()) {
                    0 -> return out.toByteArray()
                    1 -> continue
                    else -> throw MeshyException("Bad chunk.")
                }
            }
        }
    }

    /** The reply to one request; `pubkey` is the static key the peer proved, hex. */
    class Reply(val from: String, val body: Map<String, Any?>, val pubkey: String)

    /**
     * One request to the daemon at `host:port`. A peer whose key is not `pinned` never sees it. With a `cancel`, the
     * exchange can be stopped from another thread; it then throws `cancelled`.
     */
    fun request(
        host: String,
        port: Int,
        me: MeshyIdentity,
        to: String,
        kind: String,
        body: Map<String, Any?> = emptyMap(),
        pinned: String? = null,
        timeoutMs: Long = 10_000,
        cancel: Cancel? = null,
        nowMs: () -> Long = System::currentTimeMillis,
    ): Reply {
        try {
            return exchange(host, port, me, to, kind, body, pinned, timeoutMs, cancel, nowMs)
        } catch (e: MeshyException) {
            // a socket closed under a read looks like the peer hanging up: say what really happened
            if (cancel?.isCancelled == true) throw CANCELLED
            throw e
        }
    }

    private fun exchange(
        host: String, port: Int, me: MeshyIdentity, to: String, kind: String, body: Map<String, Any?>, pinned: String?,
        timeoutMs: Long, cancel: Cancel?, nowMs: () -> Long,
    ): Reply {
        if (to != "*" && !validName(to)) throw MeshyException("Bad peer name.")
        if (cancel?.isCancelled == true) throw CANCELLED
        val deadline = System.currentTimeMillis() + timeoutMs
        val socket = Socket()
        try {
            cancel?.attach(socket)
            try {
                socket.connect(InetSocketAddress(host, port), timeoutMs.coerceIn(1, Int.MAX_VALUE.toLong()).toInt())
            } catch (e: SocketTimeoutException) {
                throw MeshyException("Could not reach $host:$port in time.", "timeout")
            } catch (e: IOException) {
                throw MeshyException("Could not reach $host:$port: ${e.message}", "closed")
            }
            socket.tcpNoDelay = true
            val out: OutputStream = socket.getOutputStream()
            val write = { b: ByteArray ->
                try {
                    out.write(b)
                    out.flush()
                } catch (e: IOException) {
                    throw MeshyException("The peer closed the connection.", "closed")
                }
            }
            val reader = Reader(socket, deadline)
            val hs = MeshyNoise.Initiator(MeshyNoise.pskFromSharedKey(me.sharedKey), me.keyPair)
            write(MAGIC + frame(hs.first()))
            val m2 = try {
                reader.frame(MAX_HANDSHAKE)
            } catch (e: MeshyException) {
                // A daemon drops a caller with the wrong shared key (or a refused name) without a word.
                if (e.code == "closed") throw MeshyException("The peer hung up during the handshake. Is the shared key right?", "closed")
                throw e
            }
            val (message, transport) = hs.finish(m2)
            val pubkey = hex(transport.remote)
            if (pinned != null && pinned != pubkey) {
                throw MeshyException("$to presented key ${pubkey.take(16)} but ${pinned.take(16)} is pinned. Not sent.", "identity")
            }
            val id = hex(ByteArray(12).also { random.nextBytes(it) })
            val req = linkedMapOf<String, Any?>(
                "v" to 1, "id" to id, "from" to me.name, "to" to to, "ts" to nowMs() / 1000, "kind" to kind, "body" to body,
            )
            val raw = Json.write(req).toByteArray(Charsets.UTF_8)
            if (raw.size > MAX_REQUEST) throw MeshyException("The request is too large.")
            write(frame(message) + seal(transport, raw))
            val r = try {
                Json.parse(String(reader.message(transport, MAX_REPLY), Charsets.UTF_8)) as? Map<*, *>
            } catch (e: Json.ParseException) {
                null
            } ?: throw MeshyException("Bad reply.")
            if ((r["v"] as? Number)?.toLong() != 1L) throw MeshyException("The peer speaks another protocol version.")
            val ts = (r["ts"] as? Number)?.toDouble()
            if (ts == null || Math.abs(nowMs() / 1000.0 - ts) > CLOCK_SKEW_SECS) {
                throw MeshyException("The peer's clock and this one differ by more than two minutes.")
            }
            val from = r["from"] as? String
            val rk = r["kind"] as? String
            if (!validName(from) || rk == null) throw MeshyException("Bad reply.")
            if (r["reply_to"] != id || r["to"] != me.name || (to != "*" && from != to)) {
                throw MeshyException("The reply does not match the request.")
            }
            @Suppress("UNCHECKED_CAST")
            val rb = (r["body"] as? Map<String, Any?>) ?: emptyMap()
            if (rk == "error") throw MeshyException("$from: ${rb["error"] as? String ?: "error"}", rb["code"] as? String)
            return Reply(from!!, rb, pubkey)
        } catch (e: MeshyNoise.Failure) {
            throw MeshyException("Handshake failed: ${e.message}", "identity")
        } finally {
            cancel?.detach()
            try {
                socket.close()
            } catch (_: IOException) {
            }
        }
    }

    data class ActionResult(val exit: Int, val output: String)

    /** Runs an action the way `meshy act` does: started as a background job, then polled with `job` until it is done. */
    fun runAction(
        host: String, port: Int, me: MeshyIdentity, to: String, action: String, args: List<String> = emptyList(),
        pinned: String? = null, pollMs: Long = 2000, timeoutMs: Long = 960_000, cancel: Cancel? = null,
        nowMs: () -> Long = System::currentTimeMillis,
    ): ActionResult {
        val deadline = System.currentTimeMillis() + timeoutMs
        val started = request(host, port, me, to, "act", mapOf("action" to action, "args" to args), pinned,
            cancel = cancel, nowMs = nowMs)
        val job = started.body["job"] as? String
        if (!validName(job)) throw MeshyException("$to did not start a job.")
        while (true) {
            if (System.currentTimeMillis() > deadline) throw MeshyException("$action on $to did not finish in time.", "timeout")
            if (cancel != null) cancel.sleep(pollMs) else Thread.sleep(pollMs)
            val r = request(host, port, me, to, "job", mapOf("job" to job), pinned, cancel = cancel, nowMs = nowMs)
            if (r.body["state"] == "done") {
                return ActionResult((r.body["exit"] as? Number)?.toInt() ?: -1, r.body["output"] as? String ?: "")
            }
        }
    }
}
