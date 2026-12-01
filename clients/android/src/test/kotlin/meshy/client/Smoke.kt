package meshy.client

import kotlin.system.exitProcess

/**
 * A walk through every request kind against a running daemon, one line per step (`ok <step> ...` or `FAIL <step> ...`).
 * tests/e2e-sdks.sh runs it; it doubles as a usage example.
 *
 * Environment: MESHY_SMOKE_ADDR (host:port), MESHY_SMOKE_KEY (shared key, hex), MESHY_SMOKE_NAME (this client's name),
 * MESHY_SMOKE_PRIVATE (this client's private key, hex), MESHY_SMOKE_REF (the sync's ref).
 */
fun main() {
    fun need(k: String): String = System.getenv(k)?.ifEmpty { null } ?: run { System.err.println("set $k"); exitProcess(2) }
    val (host, port) = need("MESHY_SMOKE_ADDR").split(":").let { it[0] to it[1].toInt() }
    var failed = false
    fun say(ok: Boolean, step: String, detail: String) {
        println("${if (ok) "ok" else "FAIL"} $step $detail")
        if (!ok) failed = true
    }
    fun code(e: Throwable) = (e as? MeshyException)?.code ?: "?"

    val identity = MeshyIdentity(need("MESHY_SMOKE_NAME"), MeshyWire.parseSharedKey(need("MESHY_SMOKE_KEY"))!!,
        MeshyNoise.KeyPair.fromPrivate(MeshyWire.unhex(need("MESHY_SMOKE_PRIVATE"))!!))
    val peer = MeshyClient(identity).peer(host, port)
    try {
        val c = peer.connect()
        say(c.firstContact, "connect", "${c.name} ${c.pubkey.take(16)}")
        val p = peer.ping()
        say(p.proto == 1 && p.version.isNotEmpty(), "ping", "${p.version} exports=${p.exports.sorted().joinToString(",")}")
        val x = peer.exports()
        say("small" in x, "exports", x.keys.sorted().joinToString(","))
        val (data, _) = peer.get("small")
        say("hello from" in data, "get", data.trim())
        val uid = peer.sync(need("MESHY_SMOKE_REF"), "from the kotlin sdk", thread = "sdk-thread")
        say(uid.isNotEmpty(), "sync", uid)
        val a = peer.actions()
        say("hello" in a && "status" in a, "actions", "${a.size}")
        val r = peer.act("hello", pollMs = 300, timeoutMs = 30_000)
        say(r.exit == 0, "act", "exit=${r.exit} ${r.output.trim()}")
        try {
            peer.ask("anything?")
            say(false, "ask", "answered while disabled")
        } catch (e: MeshyException) { say(e.code == "disabled", "ask", code(e)) }
        try {
            peer.approve("nosuch", "ab".repeat(32), approve = true)
            say(false, "approve", "accepted a made-up approval")
        } catch (e: MeshyException) { say(e.code == "bad_request", "approve", "${code(e)} ${MeshyAttention.plain(e.message ?: "")}") }
        val at = peer.attention()
        say(at.exported && at.approve, "attention", "items=${at.items.size}")
        // A pin store that holds another key for this name: nothing past hello may go out.
        val wrong = MeshyClient(identity, MemoryPins(mapOf(c.name to "00".repeat(32))))
        try {
            wrong.peer(host, port).ping()
            say(false, "pinning", "talked to a key that is not the pinned one")
        } catch (e: MeshyException) { say(e.code == "identity", "pinning", code(e)) }
    } catch (e: Exception) {
        say(false, "error", "${code(e)} ${e.message}")
    }
    exitProcess(if (failed) 1 else 0)
}
