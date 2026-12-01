package meshy.client

/**
 * A workspace's attention file, as its `attention` export serves it: JSON lines written by the daemon (and by any
 * other tool that appends to the same file). Each line has `id, ts, type, of, text`, and may carry `workspace, tier,
 * key, thread, deliver_after`. An approval is `type: mesh-approval` with `approval` (its id), `hash`, `tool` and
 * `input`. A `type: resolved` line with `of: <id>` closes an earlier line (answered, expired, fixed).
 */
object MeshyAttention {
    /** `call` is the deferred call in one line: a Bash command as it is, anything else as JSON. */
    data class Approval(val id: String, val hash: String, val tool: String, val call: String)

    /** `ts` is Unix seconds; `tier` is `interrupt` or `digest` (lines without a tier count as interrupts). */
    data class Item(
        val id: String,
        val ts: Double,
        val type: String,
        val text: String,
        val tier: String,
        val thread: String?,
        val approval: Approval?,
    )

    /** `last` is Unix seconds; `every` the seconds between beats (0: no schedule). */
    data class Pulse(val last: Double, val every: Double, val ok: Boolean, val note: String?)

    private val APPROVAL_ID = Regex("^[A-Za-z0-9_-]{1,64}$")
    private val HASH = Regex("^[0-9a-f]{64}$")

    /** The open lines, newest first: every line no later `resolved` line closes, without `silent` ones. */
    fun open(data: String): List<Item> {
        val lines = data.split('\n').filter { it.isNotBlank() }.mapNotNull {
            try {
                Json.parse(it) as? Map<*, *>
            } catch (_: Json.ParseException) {
                null // a torn or foreign line: skip it
            }
        }
        val closed = lines.filter { it["type"] == "resolved" }.mapNotNull { it["of"] as? String }.toSet()
        val out = ArrayList<Item>()
        for (l in lines) {
            val id = l["id"] as? String ?: continue
            if (id.isEmpty() || id in closed) continue
            val type = l["type"] as? String ?: ""
            if (type == "resolved") continue
            val tier = when (l["tier"]) { "digest" -> "digest"; "silent" -> "silent"; else -> "interrupt" }
            if (tier == "silent") continue
            var approval: Approval? = null
            val a = l["approval"] as? String
            val h = l["hash"] as? String
            if (type == "mesh-approval" && a != null && h != null && APPROVAL_ID.matches(a) && HASH.matches(h)) {
                val tool = l["tool"] as? String ?: ""
                approval = Approval(a, h, tool, callText(tool, l["input"]))
            }
            out.add(Item(id, (l["ts"] as? Number)?.toDouble() ?: 0.0, type, l["text"] as? String ?: "", tier,
                (l["thread"] as? String)?.ifEmpty { null }, approval))
        }
        return out.sortedByDescending { it.ts }
    }

    /** The deferred call in one line: a Bash command as it is, anything else as JSON (keys sorted). */
    fun callText(tool: String, input: Any?): String {
        if (tool == "Bash") (input as? Map<*, *>)?.get("command")?.let { if (it is String) return it }
        return if (input == null) "" else Json.write(sorted(input))
    }

    private fun sorted(v: Any?): Any? = when (v) {
        is Map<*, *> -> v.entries.sortedBy { it.key.toString() }.associate { it.key.toString() to sorted(it.value) }
        is List<*> -> v.map { sorted(it) }
        else -> v
    }

    /** `pulses` from a ping reply; anything malformed is left out. */
    fun pulses(v: Any?): Map<String, Pulse> {
        val out = LinkedHashMap<String, Pulse>()
        for ((name, p) in v as? Map<*, *> ?: return out) {
            val r = p as? Map<*, *> ?: continue
            val last = (r["last"] as? Number)?.toDouble() ?: continue
            out[name.toString()] = Pulse(last, (r["every"] as? Number)?.toDouble() ?: 0.0, r["ok"] != false,
                (r["note"] as? String)?.ifEmpty { null })
        }
        return out
    }

    /** Late: no beat within `every` plus half of it (at least 60 s), as the daemon's watcher decides. */
    fun late(p: Pulse, now: Double): Boolean = p.every > 0 && now > p.last + p.every + maxOf(Math.floor(p.every / 2), 60.0)

    /** Pulses that need a look, as "name: why", sorted by name. */
    fun problems(pulses: Map<String, Pulse>, now: Double): List<String> = pulses.keys.sorted().mapNotNull { n ->
        val p = pulses.getValue(n)
        when {
            !p.ok -> "$n: failed" + (p.note?.let { " ($it)" } ?: "")
            late(p, now) -> "$n: late"
            else -> null
        }
    }

    /** A peer's error as a person should read it: without the `name: name: ` prefixes (the client's, then the daemon's). */
    fun plain(message: String): String = message.replace(Regex("^(?:[A-Za-z0-9._-]+: )+"), "")
}
