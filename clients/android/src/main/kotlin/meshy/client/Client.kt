package meshy.client

/** The high-level client: an identity, a pin store, and one [MeshyPeer] per daemon address. */
class MeshyClient(val identity: MeshyIdentity, val pins: PinStore = MemoryPins()) {
    companion object {
        const val DEFAULT_PORT = 7480
        /** The longest `text`, `question` or `note` a daemon keeps, in bytes. */
        const val TEXT_MAX = 2000
        /** The longest `ref` a daemon keeps, in characters. */
        const val REF_MAX = 200
        /** The export that serves a workspace's attention file, by convention. */
        const val ATTENTION_EXPORT = "attention"
    }

    /**
     * A daemon at `host:port`. With `name`, the peer refuses a daemon answering under another name, and sends nothing
     * before the key is known when that name is already pinned.
     */
    fun peer(host: String, port: Int = DEFAULT_PORT, name: String? = null): MeshyPeer {
        if (name != null && !MeshyWire.validName(name)) throw MeshyException("Bad peer name.")
        return MeshyPeer(this, host, port, name)
    }
}

/** What [MeshyPeer.connect] learned. `firstContact`: the key was pinned just now; compare it once with `meshy identity` there. */
data class MeshyContact(val name: String, val pubkey: String, val firstContact: Boolean, val version: String?)

/** `ping`'s answer. */
data class MeshyPing(
    val name: String,
    val version: String,
    val proto: Int,
    val caps: List<String>,
    val ask: Boolean,
    val act: Boolean,
    val worker: Boolean,
    val exports: List<String>,
    val pulses: Map<String, MeshyAttention.Pulse>,
)

/** The open lines of an attention export, whether the peer takes approvals, and whether it has the export at all. */
data class MeshyAttentionResult(val items: List<MeshyAttention.Item>, val approve: Boolean, val exported: Boolean)

/**
 * One daemon. Its name is learned with a `hello` on first use (or given), its key pinned on first contact (trust on
 * first use), and every later request goes only to that key.
 *
 * Every call blocks: on Android, call it from `withContext(Dispatchers.IO)` or an executor, never the main thread. Pass
 * a [MeshyWire.Cancel] to stop a long call (an `ask`, an `act`) from another thread.
 */
class MeshyPeer internal constructor(
    private val client: MeshyClient,
    val host: String,
    val port: Int,
    private var expected: String?,
) {
    private var contact: MeshyContact? = null

    /** The daemon's name, once known (or as given). */
    val name: String? @Synchronized get() = expected

    /**
     * Learns who answers at this address and pins its key on first contact. Throws `identity` when the key is not the
     * pinned one; nothing past `hello` is sent then.
     */
    @Synchronized
    fun connect(cancel: MeshyWire.Cancel? = null): MeshyContact {
        contact?.let { return it }
        val pins = client.pins
        expected?.let { e -> pins.pin(e)?.let { return MeshyContact(e, it, false, null).also { c -> contact = c } } }
        val hello = MeshyWire.request(host, port, client.identity, "*", "hello", cancel = cancel)
        expected?.let { if (hello.from != it) throw MeshyException("Expected $it but ${hello.from} answered. Nothing was sent.", "identity") }
        val pinned = pins.pin(hello.from)
        if (pinned != null && pinned != hello.pubkey) {
            throw MeshyException(
                "${hello.from} answers with key ${hello.pubkey.take(16)} but ${pinned.take(16)} is pinned. Nothing was sent.", "identity")
        }
        if (pinned == null) pins.setPin(hello.from, hello.pubkey)
        expected = hello.from
        return MeshyContact(hello.from, hello.pubkey, pinned == null, hello.body["version"] as? String).also { contact = it }
    }

    /** Any request kind, to the pinned key only. Returns the reply body; throws [MeshyException] with the peer's code. */
    fun request(kind: String, body: Map<String, Any?> = emptyMap(), timeoutMs: Long = 10_000, cancel: MeshyWire.Cancel? = null): Map<String, Any?> {
        val c = connect(cancel)
        return MeshyWire.request(host, port, client.identity, c.name, kind, body, c.pubkey, timeoutMs, cancel).body
    }

    private fun strings(v: Any?): List<String> = (v as? List<*>)?.filterIsInstance<String>() ?: emptyList()

    /** Version, capabilities, what is turned on, export names and pulses. */
    fun ping(): MeshyPing {
        val b = request("ping")
        return MeshyPing(
            name = b["name"] as? String ?: (name ?: ""),
            version = b["version"] as? String ?: "",
            proto = (b["proto"] as? Number)?.toInt() ?: 0,
            caps = strings(b["caps"]),
            ask = b["ask"] == true,
            act = b["act"] == true,
            worker = b["worker"] == true,
            exports = strings(b["exports"]),
            pulses = MeshyAttention.pulses(b["pulses"]),
        )
    }

    /** Export name -> description. */
    fun exports(): Map<String, String> =
        (request("exports")["exports"] as? Map<*, *>)?.entries?.associate { it.key.toString() to (it.value as? String ?: "") } ?: emptyMap()

    /** A named export's data, and whether it was cut. Callers pass no arguments; the daemon serves only what it lists. */
    fun get(name: String): Pair<String, Boolean> {
        if (!MeshyWire.validName(name)) throw MeshyException("Bad export name.", "bad_request")
        val b = request("get", mapOf("name" to name))
        return (b["data"] as? String ?: "") to (b["truncated"] == true)
    }

    /** A question for the peer's read-only Claude. Can take a couple of minutes. */
    fun ask(question: String, timeoutMs: Long = 180_000, cancel: MeshyWire.Cancel? = null): String {
        val q = question.trim()
        if (q.isEmpty()) throw MeshyException("Empty question.", "bad_request")
        if (q.toByteArray().size > MeshyClient.TEXT_MAX) throw MeshyException("Keep the question under ${MeshyClient.TEXT_MAX} bytes.", "bad_request")
        return request("ask", mapOf("question" to q), timeoutMs, cancel)["answer"] as? String ?: ""
    }

    /**
     * A signal: a reference and one line of text, delivered now or not at all (a client never queues). `wantReply` asks
     * the peer's worker to answer; `thread` and `replyTo` place it in a conversation. Returns its uid there.
     */
    fun sync(ref: String = "", text: String, wantReply: Boolean = false, thread: String? = null, replyTo: String? = null, uid: String? = null): String {
        val t = text.trim()
        if (t.isEmpty()) throw MeshyException("Empty text.", "bad_request")
        if (t.toByteArray().size > MeshyClient.TEXT_MAX) throw MeshyException("Keep the text under ${MeshyClient.TEXT_MAX} bytes.", "bad_request")
        if (ref.length > MeshyClient.REF_MAX) throw MeshyException("Keep the reference under ${MeshyClient.REF_MAX} characters.", "bad_request")
        val body = linkedMapOf<String, Any?>("ref" to ref, "text" to t)
        if (wantReply) body["want_reply"] = true
        if (!thread.isNullOrEmpty()) body["thread"] = thread
        if (!replyTo.isNullOrEmpty()) body["reply_to"] = replyTo
        if (!uid.isNullOrEmpty()) body["uid"] = uid
        return request("sync", body)["uid"] as? String ?: ""
    }

    /** Action name -> description, built-in and configured. */
    fun actions(): Map<String, String> =
        (request("act", mapOf("action" to "list"))["actions"] as? Map<*, *>)?.entries?.associate { it.key.toString() to (it.value as? String ?: "") }
            ?: emptyMap()

    /** Runs an allowlisted action as a background job and waits for it. `act("claude", listOf("<skill>", "input"))` runs a skill there, read-only. */
    fun act(action: String, args: List<String> = emptyList(), pollMs: Long = 2000, timeoutMs: Long = 960_000, cancel: MeshyWire.Cancel? = null): MeshyWire.ActionResult {
        val c = connect(cancel)
        return MeshyWire.runAction(host, port, client.identity, c.name, action, args, c.pubkey, pollMs, timeoutMs, cancel)
    }

    /**
     * An answer to a deferred call of the peer's worker. The daemon takes it only from a name under its
     * `[approvals.approvers]` with exactly this client's key, with the call's hash, once. Returns the approval's state.
     */
    fun approve(id: String, hash: String, approve: Boolean, note: String = ""): String {
        if (!Regex("^[A-Za-z0-9_-]{1,64}$").matches(id) || !Regex("^[0-9a-f]{64}$").matches(hash)) {
            throw MeshyException("Bad approval id or hash.", "bad_request")
        }
        val n = note.trim()
        if (n.toByteArray().size > MeshyClient.TEXT_MAX) throw MeshyException("Keep the note under ${MeshyClient.TEXT_MAX} bytes.", "bad_request")
        val b = request("approve", mapOf("id" to id, "hash" to hash, "decision" to if (approve) "yes" else "no", "note" to n))
        return b["state"] as? String ?: if (approve) "approved" else "rejected"
    }

    /**
     * The open lines of the peer's attention export, newest first, and whether it takes approvals. A peer without the
     * export has nothing to show; one whose file does not exist yet has an empty list.
     */
    fun attention(export: String = MeshyClient.ATTENTION_EXPORT): MeshyAttentionResult {
        val p = ping()
        val approve = "approve" in p.caps
        if (export !in p.exports) return MeshyAttentionResult(emptyList(), approve, false)
        val data = try {
            get(export).first
        } catch (e: MeshyException) {
            if (e.message?.contains("no such file", ignoreCase = true) != true) throw e
            ""
        }
        return MeshyAttentionResult(MeshyAttention.open(data), approve, true)
    }
}
