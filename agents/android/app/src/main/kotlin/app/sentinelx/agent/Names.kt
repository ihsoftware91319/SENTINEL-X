package app.sentinelx.agent

import java.nio.ByteBuffer
import org.json.JSONArray
import org.json.JSONObject

/**
 * One question for the address of a name, as an app sent it. The packets come from Android, but their content from any app on the
 * phone, so everything here is read with suspicion and a packet that is not understood is dropped.
 */
class Question(val packet: ByteArray, val source: ByteArray, val sourcePort: Int, val target: ByteArray, val name: String, val body: ByteArray, private val questionEnd: Int) {
    /** "No such name", which is what a blocked name gets. */
    fun refusal(): ByteArray = body.copyOf(questionEnd).also {
        it[2] = (0x80 or (it[2].toInt() and 0x01)).toByte() // An answer, and whether the app asked for more digging.
        it[3] = 0x83.toByte() // Digging is available, and the name does not exist.
        for (n in 6..11) it[n] = 0
    }

    /** Whether [answer] belongs to this question. Anybody on the network could send something to the same port. */
    fun fits(answer: ByteArray): Boolean =
        answer.size >= questionEnd && answer[0] == body[0] && answer[1] == body[1] && answer[2] < 0 &&
            (HEADER until questionEnd).all { lower(answer[it]) == lower(body[it]) }

    /** [answer] as a packet back to the app that asked. */
    fun reply(answer: ByteArray): ByteArray {
        val size = IP + UDP + answer.size
        val out = ByteBuffer.allocate(size)
        out.put(0x45).put(0).putShort(size.toShort()).putInt(0).put(64).put(PROTOCOL_UDP).putShort(0).put(target).put(source)
        out.putShort(10, checksum(out.array(), 0, IP))
        out.putShort(PORT.toShort()).putShort(sourcePort.toShort()).putShort((UDP + answer.size).toShort()).putShort(0).put(answer)
        // The checksum covers the addresses too, in the order of a header that is never sent.
        val covered = ByteBuffer.allocate(12 + UDP + answer.size)
        covered.put(target).put(source).put(0).put(PROTOCOL_UDP).putShort((UDP + answer.size).toShort()).put(out.array(), IP, UDP + answer.size)
        val sum = checksum(covered.array(), 0, covered.capacity())
        out.putShort(IP + 6, if (sum == 0.toShort()) -1 else sum)
        return out.array()
    }

    companion object {
        private const val IP = 20
        private const val UDP = 8
        private const val HEADER = 12
        private const val PORT = 53
        private const val PROTOCOL_UDP: Byte = 17

        private fun lower(b: Byte) = if (b in 65..90) (b + 32).toByte() else b

        private fun checksum(bytes: ByteArray, from: Int, size: Int): Short {
            var sum = 0L
            for (i in from until from + size step 2) {
                sum += (bytes[i].toInt() and 0xff shl 8) or if (i + 1 < from + size) bytes[i + 1].toInt() and 0xff else 0
            }
            while (sum shr 16 != 0L) sum = (sum and 0xffff) + (sum shr 16)
            return sum.inv().toShort()
        }

        /** Null for anything but one plain question over UDP and IPv4. */
        fun read(packet: ByteArray, size: Int = packet.size): Question? {
            fun byte(i: Int) = packet[i].toInt() and 0xff
            fun pair(i: Int) = byte(i) shl 8 or byte(i + 1)
            if (size < IP + UDP + HEADER || byte(0) shr 4 != 4 || packet[9] != PROTOCOL_UDP) return null
            val head = (byte(0) and 15) * 4
            // A part of a bigger packet has no ports of its own.
            if (head < IP || size < head + UDP + HEADER || pair(2) != size || pair(6) and 0x3fff != 0 || pair(head + 2) != PORT || pair(head + 4) != size - head) return null
            val body = packet.copyOfRange(head + UDP, size)
            fun at(i: Int) = body[i].toInt() and 0xff
            if (at(2) and 0xf8 != 0 || (at(4) shl 8 or at(5)) != 1) return null
            val name = StringBuilder()
            var i = HEADER
            while (true) {
                if (i >= body.size) return null
                val length = at(i++)
                if (length == 0) break
                if (length > 63 || i + length > body.size || name.length + length > 254) return null
                if (name.isNotEmpty()) name.append('.')
                repeat(length) { n -> body[i + n].toInt().toChar().let { name.append(if (it in '!'..'~') it.lowercaseChar() else '?') } }
                i += length
            }
            if (name.isEmpty() || i + 4 > body.size) return null
            return Question(packet.copyOf(size), packet.copyOfRange(12, 16), pair(head), packet.copyOfRange(16, 20), name.toString(), body, i + 4)
        }
    }
}

/** A name that an app asked for. [app] is null when Android did not tell which one it was. */
data class Asked(val app: String?, val name: String, val count: Int, val firstAt: Long, val lastAt: Long, val blocked: Int = 0)

/** What the apps asked for in the last days, and which names the owner blocked. */
data class NameBook(val asked: Map<String, Asked> = emptyMap(), val blocked: Set<String> = emptySet()) {
    fun isBlocked(name: String): Boolean {
        var rest = name
        while (true) {
            if (rest in blocked) return true
            rest = rest.substringAfter('.', "").ifEmpty { return false }
        }
    }

    fun heard(app: String?, name: String, at: Long, refused: Boolean): NameBook {
        val key = "${app.orEmpty()}|$name"
        val old = asked[key]
        val now = old?.copy(count = old.count + 1, lastAt = at, blocked = old.blocked + if (refused) 1 else 0) ?: Asked(app, name, 1, at, at, if (refused) 1 else 0)
        return copy(asked = asked + (key to now)).let { if (it.asked.size > MOST + MOST / 10) it.tidy(at) else it }
    }

    /** Forgets what is old, and the oldest beyond a limit. */
    fun tidy(now: Long): NameBook {
        val young = asked.filterValues { it.lastAt > now - KEPT }
        return copy(asked = if (young.size <= MOST) young else young.entries.sortedByDescending { it.value.lastAt }.take(MOST).associate { it.key to it.value })
    }

    fun toJson(): JSONObject = JSONObject().put("blocked", JSONArray(blocked.sorted())).put("asked", JSONArray(asked.values.map {
        JSONObject().put("app", it.app ?: JSONObject.NULL).put("name", it.name).put("count", it.count).put("first", it.firstAt).put("last", it.lastAt).put("blocked", it.blocked)
    }))

    companion object {
        const val KEPT = 3 * 24 * 3_600_000L
        const val MOST = 3_000

        fun of(json: JSONObject): NameBook {
            val rows = json.getJSONArray("asked").let { a -> List(a.length(), a::getJSONObject) }.map {
                Asked(if (it.isNull("app")) null else it.getString("app"), it.getString("name"), it.getInt("count"), it.getLong("first"), it.getLong("last"), it.getInt("blocked"))
            }
            return NameBook(rows.associateBy { "${it.app.orEmpty()}|${it.name}" }, json.getJSONArray("blocked").let { a -> List(a.length(), a::getString) }.toSet())
        }
    }
}

/** What somebody typed or pasted, as a name that can be blocked. Null when it is none. */
fun plainName(typed: String): String? {
    val name = typed.trim().lowercase().substringAfter("://").substringBefore('/').substringBefore(':').trim('.')
    val parts = name.split('.')
    val valid = name.length <= 253 && parts.size >= 2 && parts.all { p -> p.length in 1..63 && p.all { it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' } }
    // An address is not a name, and blocking a whole ending such as "com" would cut off most of the internet.
    return name.takeIf { valid && !parts.last().all(Char::isDigit) }
}
