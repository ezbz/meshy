package meshy.client

/**
 * The small JSON the wire needs, with no dependency: objects are `Map<String, Any?>`, arrays `List<Any?>`, numbers
 * `Long` (integral) or `Double`, plus `String`, `Boolean` and `null`.
 */
object Json {
    class ParseException(message: String) : Exception(message)

    fun parse(s: String): Any? {
        val p = Parser(s)
        p.ws()
        val v = p.value(0)
        p.ws()
        if (p.i != s.length) throw ParseException("Trailing data at ${p.i}.")
        return v
    }

    fun write(v: Any?): String = StringBuilder().also { write(it, v) }.toString()

    private fun write(b: StringBuilder, v: Any?) {
        when (v) {
            null -> b.append("null")
            is String -> str(b, v)
            is Boolean -> b.append(v)
            is Int, is Long, is Short, is Byte -> b.append(v)
            is Double -> b.append(if (v.isFinite()) v.toString() else "null")
            is Float -> write(b, v.toDouble())
            is Map<*, *> -> {
                b.append('{')
                var first = true
                for ((k, x) in v) {
                    if (!first) b.append(',')
                    first = false
                    str(b, k.toString())
                    b.append(':')
                    write(b, x)
                }
                b.append('}')
            }
            is Iterable<*> -> {
                b.append('[')
                var first = true
                for (x in v) {
                    if (!first) b.append(',')
                    first = false
                    write(b, x)
                }
                b.append(']')
            }
            is Array<*> -> write(b, v.asList())
            else -> throw IllegalArgumentException("Not JSON: ${v::class.java.name}")
        }
    }

    private fun str(b: StringBuilder, s: String) {
        b.append('"')
        for (c in s) {
            when (c) {
                '"' -> b.append("\\\"")
                '\\' -> b.append("\\\\")
                '\n' -> b.append("\\n")
                '\r' -> b.append("\\r")
                '\t' -> b.append("\\t")
                else -> if (c < ' ' || c == ' ' || c == ' ') b.append(String.format("\\u%04x", c.code)) else b.append(c)
            }
        }
        b.append('"')
    }

    private class Parser(val s: String) {
        var i = 0

        fun ws() {
            while (i < s.length && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++
        }

        fun fail(what: String): Nothing = throw ParseException("$what at $i.")

        fun value(depth: Int): Any? {
            if (depth > 128) fail("Too deep")
            if (i >= s.length) fail("Unexpected end")
            return when (s[i]) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> string()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> number()
            }
        }

        fun lit(w: String, v: Any?): Any? {
            if (!s.startsWith(w, i)) fail("Bad literal")
            i += w.length
            return v
        }

        fun obj(depth: Int): Map<String, Any?> {
            val m = LinkedHashMap<String, Any?>()
            i++
            ws()
            if (i < s.length && s[i] == '}') { i++; return m }
            while (true) {
                ws()
                if (i >= s.length || s[i] != '"') fail("Expected a key")
                val k = string()
                ws()
                if (i >= s.length || s[i] != ':') fail("Expected ':'")
                i++
                ws()
                m[k] = value(depth + 1)
                ws()
                if (i >= s.length) fail("Unexpected end")
                when (s[i++]) {
                    ',' -> continue
                    '}' -> return m
                    else -> { i--; fail("Expected ',' or '}'") }
                }
            }
        }

        fun arr(depth: Int): List<Any?> {
            val l = ArrayList<Any?>()
            i++
            ws()
            if (i < s.length && s[i] == ']') { i++; return l }
            while (true) {
                ws()
                l.add(value(depth + 1))
                ws()
                if (i >= s.length) fail("Unexpected end")
                when (s[i++]) {
                    ',' -> continue
                    ']' -> return l
                    else -> { i--; fail("Expected ',' or ']'") }
                }
            }
        }

        fun string(): String {
            i++
            val b = StringBuilder()
            while (true) {
                if (i >= s.length) fail("Unterminated string")
                val c = s[i++]
                when {
                    c == '"' -> return b.toString()
                    c == '\\' -> {
                        if (i >= s.length) fail("Bad escape")
                        when (val e = s[i++]) {
                            '"' -> b.append('"')
                            '\\' -> b.append('\\')
                            '/' -> b.append('/')
                            'b' -> b.append('\b')
                            'f' -> b.append('\u000c')
                            'n' -> b.append('\n')
                            'r' -> b.append('\r')
                            't' -> b.append('\t')
                            'u' -> {
                                if (i + 4 > s.length) fail("Bad escape")
                                b.append(s.substring(i, i + 4).toIntOrNull(16)?.toChar() ?: fail("Bad escape"))
                                i += 4
                            }
                            else -> fail("Bad escape \\$e")
                        }
                    }
                    c < ' ' -> fail("Control character in string")
                    else -> b.append(c)
                }
            }
        }

        fun number(): Any {
            val start = i
            if (i < s.length && s[i] == '-') i++
            while (i < s.length && s[i].isDigit()) i++
            var integral = true
            if (i < s.length && s[i] == '.') { integral = false; i++; while (i < s.length && s[i].isDigit()) i++ }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                integral = false
                i++
                if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
                while (i < s.length && s[i].isDigit()) i++
            }
            val t = s.substring(start, i)
            if (t.isEmpty() || t == "-") fail("Bad value")
            return if (integral) t.toLongOrNull() ?: t.toDouble() else t.toDoubleOrNull() ?: fail("Bad number")
        }
    }
}
