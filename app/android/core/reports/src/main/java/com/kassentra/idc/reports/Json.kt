package com.kassentra.idc.reports

/** Small strict JSON codec for the whitelist records; no platform dependency, no automatic object mapping. */
object MiniJson {
    fun quote(value: String): String {
        val out = StringBuilder(value.length + 2)
        out.append('"')
        for (ch in value) {
            when (ch) {
                '"' -> out.append("\\\"")
                '\\' -> out.append("\\\\")
                '\b' -> out.append("\\b")
                '\u000C' -> out.append("\\f")
                '\n' -> out.append("\\n")
                '\r' -> out.append("\\r")
                '\t' -> out.append("\\t")
                else -> if (ch < ' ') out.append("\\u").append(ch.code.toString(16).padStart(4, '0')) else out.append(ch)
            }
        }
        out.append('"')
        return out.toString()
    }

    fun stringify(value: Any?): String = when (value) {
        null -> "null"
        is String -> quote(value)
        is Boolean -> if (value) "true" else "false"
        is Int, is Long, is Short, is Byte -> value.toString()
        is Float -> if (value.isFinite()) value.toString() else "null"
        is Double -> if (value.isFinite()) value.toString() else "null"
        is Map<*, *> -> value.entries.joinToString(",", "{", "}") { (k, v) -> quote(k.toString()) + ":" + stringify(v) }
        is Iterable<*> -> value.joinToString(",", "[", "]") { stringify(it) }
        is Array<*> -> value.joinToString(",", "[", "]") { stringify(it) }
        else -> quote(value.toString())
    }

    class ParseError(message: String) : Exception(message)

    fun parse(text: String): Any? {
        val p = Parser(text)
        val value = p.value()
        p.space()
        if (!p.end()) throw ParseError("trailing")
        return value
    }

    private class Parser(private val s: String) {
        private var i = 0
        private var depth = 0
        fun end() = i >= s.length
        fun space() { while (i < s.length && s[i].let { it == ' ' || it == '\n' || it == '\r' || it == '\t' }) i++ }
        fun value(): Any? {
            space()
            if (i >= s.length) throw ParseError("eof")
            return when (s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                't' -> literal("true", true)
                'f' -> literal("false", false)
                'n' -> literal("null", null)
                '-', in '0'..'9' -> number()
                else -> throw ParseError("value")
            }
        }
        private fun literal(word: String, value: Any?): Any? {
            if (!s.startsWith(word, i)) throw ParseError("literal")
            i += word.length; return value
        }
        private fun obj(): Map<String, Any?> {
            if (++depth > 64) throw ParseError("deep")
            i++
            val map = LinkedHashMap<String, Any?>()
            space()
            if (i < s.length && s[i] == '}') { i++; depth--; return map }
            while (true) {
                space()
                if (i >= s.length || s[i] != '"') throw ParseError("key")
                val key = str()
                space()
                if (i >= s.length || s[i] != ':') throw ParseError("colon")
                i++
                map[key] = value()
                space()
                if (i >= s.length) throw ParseError("eof")
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; depth--; return map }
                    else -> throw ParseError("object")
                }
            }
        }
        private fun arr(): List<Any?> {
            if (++depth > 64) throw ParseError("deep")
            i++
            val list = ArrayList<Any?>()
            space()
            if (i < s.length && s[i] == ']') { i++; depth--; return list }
            while (true) {
                list.add(value())
                space()
                if (i >= s.length) throw ParseError("eof")
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; depth--; return list }
                    else -> throw ParseError("array")
                }
            }
        }
        private fun str(): String {
            i++
            val out = StringBuilder()
            while (i < s.length) {
                val ch = s[i++]
                when (ch) {
                    '"' -> return out.toString()
                    '\\' -> {
                        if (i >= s.length) throw ParseError("escape")
                        when (val e = s[i++]) {
                            '"' -> out.append('"')
                            '\\' -> out.append('\\')
                            '/' -> out.append('/')
                            'b' -> out.append('\b')
                            'f' -> out.append('\u000C')
                            'n' -> out.append('\n')
                            'r' -> out.append('\r')
                            't' -> out.append('\t')
                            'u' -> {
                                if (i + 4 > s.length) throw ParseError("unicode")
                                val code = s.substring(i, i + 4).toIntOrNull(16) ?: throw ParseError("unicode")
                                i += 4
                                out.append(code.toChar())
                            }
                            else -> throw ParseError("escape")
                        }
                    }
                    else -> if (ch < ' ') throw ParseError("control") else out.append(ch)
                }
            }
            throw ParseError("string")
        }
        private fun number(): Any {
            val start = i
            if (s[i] == '-') i++
            if (i >= s.length || s[i] !in '0'..'9') throw ParseError("number")
            while (i < s.length && s[i] in '0'..'9') i++
            var decimal = false
            if (i < s.length && s[i] == '.') {
                decimal = true; i++
                if (i >= s.length || s[i] !in '0'..'9') throw ParseError("number")
                while (i < s.length && s[i] in '0'..'9') i++
            }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                decimal = true; i++
                if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
                if (i >= s.length || s[i] !in '0'..'9') throw ParseError("number")
                while (i < s.length && s[i] in '0'..'9') i++
            }
            val raw = s.substring(start, i)
            return if (decimal) raw.toDoubleOrNull() ?: throw ParseError("number") else raw.toLongOrNull() ?: raw.toDouble()
        }
    }
}
