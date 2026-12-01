package meshy.client

import java.io.File

/**
 * Where a client keeps the keys it pinned: peer name -> public key (hex). Pins are not secrets, but losing them
 * re-opens trust on first use, so keep them somewhere that lasts. On Android, back it with `SharedPreferences`
 * (see the README); [FilePins] in the app's files directory works too.
 */
interface PinStore {
    fun pin(name: String): String?
    fun setPin(name: String, key: String)
}

/** Pins that live as long as the object. */
class MemoryPins(initial: Map<String, String> = emptyMap()) : PinStore {
    private val pins = HashMap(initial)
    @Synchronized override fun pin(name: String): String? = pins[name]
    @Synchronized override fun setPin(name: String, key: String) { pins[name] = key }
    @Synchronized fun remove(name: String) { pins.remove(name) }
    @Synchronized fun all(): Map<String, String> = HashMap(pins)
}

/** Pins in a JSON file readable only by its owner, written atomically on every change. */
class FilePins(private val file: File) : PinStore {
    private var cache: MutableMap<String, String>? = null

    private fun load(): MutableMap<String, String> = cache ?: run {
        val m = HashMap<String, String>()
        try {
            if (file.exists()) (Json.parse(file.readText()) as? Map<*, *>)?.forEach { (k, v) -> if (v is String) m[k.toString()] = v }
        } catch (_: Exception) {
        }
        cache = m
        m
    }

    private fun save(m: Map<String, String>) {
        file.absoluteFile.parentFile?.mkdirs()
        val tmp = File(file.path + ".tmp")
        tmp.writeText(Json.write(m.toSortedMap()))
        tmp.setReadable(false, false); tmp.setReadable(true, true)
        tmp.setWritable(false, false); tmp.setWritable(true, true)
        if (!tmp.renameTo(file)) {
            file.delete()
            tmp.renameTo(file)
        }
    }

    @Synchronized override fun pin(name: String): String? = load()[name]
    @Synchronized override fun setPin(name: String, key: String) { load().also { it[name] = key; save(it) } }
    @Synchronized fun remove(name: String) { load().also { if (it.remove(name) != null) save(it) } }
    @Synchronized fun all(): Map<String, String> = HashMap(load())
}
