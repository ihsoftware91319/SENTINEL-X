package app.sentinelx.agent

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

private val ASKER = byteArrayOf(10, 111, (222).toByte(), 1)
private val RESOLVER = byteArrayOf(10, 111, (222).toByte(), 2)

/** A question as Android sends it, put together by hand from the standards. */
internal fun question(name: String, port: Int = 40_000, more: ByteArray = ByteArray(0)): ByteArray {
    val body = ByteArrayOutputStream().apply {
        write(byteArrayOf(0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, if (more.isEmpty()) 0 else 1))
        name.split('.').forEach { write(it.length); write(it.toByteArray()) }
        write(byteArrayOf(0, 0, 1, 0, 1))
        write(more)
    }.toByteArray()
    return ByteBuffer.allocate(28 + body.size).put(0x45).put(0).putShort((28 + body.size).toShort()).putInt(0).put(64).put(17).putShort(0).put(ASKER).put(RESOLVER)
        .putShort(port.toShort()).putShort(53).putShort((8 + body.size).toShort()).putShort(0).put(body).array()
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [29])
class NamesTest {
    private val now = 1_800_000_000_000L

    @Test
    fun readsTheNameAndIgnoresCapitals() {
        val q = Question.read(question("Ads.Example.COM"))!!
        assertEquals("ads.example.com", q.name)
        assertEquals(40_000, q.sourcePort)
        assertArrayEquals(ASKER, q.source)
    }

    @Test
    fun brokenPacketsAreDroppedAndNeverCrash() {
        val good = question("example.com")
        for (size in good.indices) assertNull("cut at $size", Question.read(good, size))
        // Every single byte set to a few odd values: anything may come out but an exception.
        for (i in good.indices) for (value in listOf(0, 1, 63, 64, 127, 192, 255)) Question.read(good.copyOf().also { it[i] = value.toByte() })
        assertNull("another port", Question.read(good.copyOf().also { it[23] = 54 }))
        assertNull("TCP", Question.read(good.copyOf().also { it[9] = 6 }))
        assertNull("a part of a packet", Question.read(good.copyOf().also { it[6] = 0x20 }))
        assertNull("a name that points into itself", Question.read(good.copyOf().also { it[40] = 0xC0.toByte() }))
    }

    /** Adds up as the receiver does. A right checksum makes everything together come out as nothing. */
    private fun sum(bytes: ByteArray): Int {
        var sum = 0
        for (i in bytes.indices step 2) sum += ((bytes[i].toInt() and 255) shl 8) + (bytes.getOrElse(i + 1) { 0 }.toInt() and 255)
        while (sum > 0xffff) sum = (sum and 0xffff) + (sum shr 16)
        return sum
    }

    @Test
    fun aBlockedNameIsAnsweredWithNoSuchName() {
        val q = Question.read(question("ads.example.com", more = byteArrayOf(0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0)))!!
        val packet = q.reply(q.refusal())
        val body = packet.copyOfRange(28, packet.size)
        assertEquals(0x81, body[2].toInt() and 255)
        assertEquals("NXDOMAIN", 3, body[3].toInt() and 15)
        assertArrayEquals(byteArrayOf(0, 1, 0, 0, 0, 0, 0, 0), body.copyOfRange(4, 12))
        assertArrayEquals("from the server", RESOLVER, packet.copyOfRange(12, 16))
        assertArrayEquals("to the app", ASKER, packet.copyOfRange(16, 20))
        assertEquals(53, packet[21].toInt())
        assertEquals(40_000, ((packet[22].toInt() and 255) shl 8) + (packet[23].toInt() and 255))
        assertEquals(0xffff, sum(packet.copyOf(20)))
        val udp = packet.size - 20
        assertEquals(0xffff, sum(RESOLVER + ASKER + byteArrayOf(0, 17, (udp shr 8).toByte(), udp.toByte()) + packet.copyOfRange(20, packet.size)))
    }

    @Test
    fun onlyTheRightAnswerIsPassedOn() {
        val q = Question.read(question("example.com"))!!
        val answer = q.refusal()
        assertTrue(q.fits(answer))
        assertFalse("another number", q.fits(answer.copyOf().also { it[0] = 9 }))
        assertFalse("another name", q.fits(answer.copyOf().also { it[14] = 'z'.code.toByte() }))
        assertFalse("a question", q.fits(q.body))
        assertFalse("too short", q.fits(answer.copyOf(11)))
    }

    @Test
    fun blockingANameBlocksWhatEndsWithIt() {
        val book = NameBook(blocked = setOf("example.com"))
        assertTrue(book.isBlocked("example.com") && book.isBlocked("a.b.example.com"))
        assertFalse(book.isBlocked("notexample.com") || book.isBlocked("com") || book.isBlocked("example.com.evil.org"))
    }

    @Test
    fun theListCountsForgetsAndSurvivesStoring() {
        var book = NameBook().heard("a.b", "x.org", now, false).heard("a.b", "x.org", now + 5, true).heard(null, "x.org", now, false)
        assertEquals(Asked("a.b", "x.org", 2, now, now + 5, 1), book.asked.getValue("a.b|x.org"))
        assertEquals(2, book.asked.size)
        book = book.copy(blocked = setOf("x.org"))
        assertEquals(book, NameBook.of(JSONObject(book.toJson().toString())))
        assertEquals(1, book.heard("a.b", "y.org", now + NameBook.KEPT + 3, false).tidy(now + NameBook.KEPT + 3).asked.count { it.value.name == "x.org" })
        repeat(4_000) { book = book.heard("a.b", "n$it.org", now + it, false) }
        assertTrue("never grows without end", book.asked.size <= NameBook.MOST * 11 / 10)
        assertNotNull("the newest stay", book.asked["a.b|n3999.org"])
        assertEquals("what is blocked stays", setOf("x.org"), book.blocked)
    }

    @Test
    fun whatCanBeBlocked() {
        assertEquals("ads.example.com", plainName(" https://Ads.Example.com:443/path "))
        listOf("com", "", "192.168.1.1", "a..b", "ex ample.com", "-", "ü.de").forEach { assertNull(it, plainName(it)) }
    }

    @Test
    fun searchingFindsAppsAndNames() {
        val book = NameBook().heard("a", "x.org", now, false).heard("a", "mail.net", now, false).heard("b", "x.org", now, false).heard("b", "x.org", now, false)
        val title = { app: String? -> if (app == "a") "Mail" else "Browser" }
        assertEquals(2, byApp(book, "", title).size)
        assertEquals(listOf("Mail" to 2), byApp(book, "MAIL", title).map { it.title to it.names.size })
        assertEquals(listOf("Browser" to 1, "Mail" to 1), byApp(book, "x.o", title).map { it.title to it.names.size })
    }
}
