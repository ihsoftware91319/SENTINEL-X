package app.sentinelx.agent

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

private const val SECRET = "a password for the vault"

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28, 36])
class VaultTest {
    @get:Rule val place = TemporaryFolder()
    private lateinit var folder: VaultFolder
    private lateinit var master: ByteArray
    private lateinit var code: String

    private fun vault(name: String) = VaultFolder(File(place.root, name), Cost(64, 1, 4))

    @Before
    fun make() {
        folder = vault("vault")
        folder.create(SECRET).let { master = it.first; code = it.second }
    }

    private fun add(name: String, content: ByteArray, to: VaultFolder = folder) = to.add(master, name, "text/plain", ByteArrayInputStream(content))
    private fun read(item: VaultItem, from: VaultFolder = folder) = ByteArrayOutputStream().also { from.read(item, it) }.toByteArray()

    /** Gives a few bytes at a time, as a slow provider of files does. */
    private class Drip(content: ByteArray) : InputStream() {
        private val inner = ByteArrayInputStream(content)
        override fun read() = inner.read()
        override fun read(b: ByteArray, off: Int, len: Int) = inner.read(b, off, minOf(len, 7_919))
    }

    @Test
    fun filesComeBackUnchangedAndAreUnreadableInTheStorage() {
        val chunk = VaultFolder.CHUNK
        listOf(0, 1, chunk - 1, chunk, chunk + 1, 3 * chunk).forEach { size ->
            val content = ByteArray(size) { "PLAINTEXT-"[it % 10].code.toByte() }
            val item = folder.add(master, "Meine Reise - سفر.pdf", "application/pdf", Drip(content))
            assertEquals("Meine Reise - سفر.pdf", item.name)
            assertEquals(size.toLong(), item.size)
            assertFalse(item.damaged)
            assertArrayEquals(content, read(item))
            folder.path.listFiles()!!.forEach { f ->
                val raw = f.readBytes().toString(Charsets.ISO_8859_1)
                listOf("PLAINTEXT", "Reise", SECRET, code).forEach { assertFalse(it, it in raw) }
            }
            folder.delete(item)
        }
        assertTrue(folder.items(master).isEmpty())
    }

    @Test
    fun onlyThePasswordOrTheCodeOpensIt() {
        assertArrayEquals(master, folder.unlock(SECRET))
        assertArrayEquals(master, folder.unlock(" " + code.lowercase().replace("-", " ").replace('0', 'o').replace('1', 'l'), recovery = true))
        assertThrows(WrongSecret::class.java) { folder.unlock("$SECRET ") }
        assertThrows(WrongSecret::class.java) { folder.unlock(code) }
        assertThrows(WrongSecret::class.java) { folder.unlock(SECRET, recovery = true) }
        val new = folder.changePassword(master, "another password")
        assertNotEquals(code, new)
        assertThrows(WrongSecret::class.java) { folder.unlock(SECRET) }
        assertThrows(WrongSecret::class.java) { folder.unlock(code, recovery = true) }
        assertArrayEquals(master, folder.unlock("another password"))
        assertArrayEquals(master, folder.unlock(new, recovery = true))
        assertThrows(VaultException::class.java) { folder.create("over the first one") }
    }

    @Test
    fun damageIsNoticed() {
        val content = ByteArray(2 * VaultFolder.CHUNK + 5) { (it / VaultFolder.CHUNK).toByte() }
        val item = add("a", content)
        val file = File(folder.path, "${item.id}.sealed")
        val whole = file.readBytes()
        val from = whole.size - content.size - 3 * 16
        val piece = VaultFolder.CHUNK + 16
        // One changed bit, two pieces swapped, and an end that is missing.
        file.writeBytes(whole.copyOf().also { it[from + 10] = (it[from + 10].toInt() xor 1).toByte() })
        assertThrows(Damaged::class.java) { read(folder.items(master).single()) }
        file.writeBytes(whole.copyOf().also { whole.copyInto(it, from, from + piece, from + 2 * piece); whole.copyInto(it, from + piece, from, from + piece) })
        assertThrows(Damaged::class.java) { read(folder.items(master).single()) }
        file.writeBytes(whole.copyOf(from + piece))
        assertTrue(folder.items(master).single().damaged)
        // A file that takes the place of another one.
        file.delete()
        File(folder.path, "${"0".repeat(32)}.sealed").writeBytes(whole)
        folder.items(master).single().run { assertTrue(damaged && name == null) }
        File(folder.path, "vault.json").delete()
        assertTrue(folder.exists)
        assertThrows(Damaged::class.java) { folder.unlock(SECRET) }
    }

    @Test
    fun whatStopsHalfWayLeavesNothing() {
        assertThrows(IOException::class.java) {
            folder.add(master, "a", "text/plain", object : InputStream() {
                var left = 2 * VaultFolder.CHUNK
                override fun read() = if (left-- > 0) 1 else throw IOException("gone")
            })
        }
        assertThrows(Stopped::class.java) { folder.add(master, "a", "text/plain", ByteArrayInputStream(ByteArray(10)), { true }) }
        assertEquals(listOf("vault.json"), folder.path.list()!!.toList())
        File(folder.path, "x.part").writeText("from before")
        folder.clearLeftovers()
        assertEquals(listOf("vault.json"), folder.path.list()!!.toList())
    }

    @Test
    fun aCopyOpensOnAnotherPhone() {
        val item = add("a.txt", "one".toByteArray())
        val copy = ByteArrayOutputStream().also { assertEquals(1, folder.copyTo(it)) }.toByteArray()
        assertThrows(VaultException::class.java) { folder.bringBack(ByteArrayInputStream(copy)) }

        val other = vault("other")
        assertEquals(1, other.bringBack(ByteArrayInputStream(copy)))
        assertArrayEquals(master, other.unlock(code, recovery = true))
        assertEquals("one", read(other.items(master).single(), other).decodeToString())
        assertEquals(item.id, other.items(master).single().id)

        // Names inside a copy lead nowhere else, and what is no copy changes nothing.
        val head = File(folder.path, "vault.json").readBytes()
        fun zip(vararg entries: Pair<String, ByteArray>) = ByteArrayOutputStream().also { out ->
            ZipOutputStream(out).use { z -> entries.forEach { (name, data) -> z.putNextEntry(ZipEntry(name)); z.write(data); z.closeEntry() } }
        }.toByteArray().inputStream()
        assertEquals(1, vault("third").bringBack(zip("../../vault.json" to head, "../../evil.txt" to head, "../${"a".repeat(32)}.sealed" to head)))
        assertEquals(setOf("vault.json", "${"a".repeat(32)}.sealed"), File(place.root, "third").list()!!.toSet())
        listOf("no zip".byteInputStream(), zip("a.txt" to head), zip("vault.json" to "{".toByteArray()), zip("vault.json" to """{"format":1}""".toByteArray()), zip("vault.json" to ByteArray(100_000) { 32 }))
            .forEach { bad -> assertThrows(VaultException::class.java) { vault("bad").bringBack(bad) } }
        assertEquals(setOf("vault", "other", "third"), place.root.list()!!.toSet())
    }

    @Test
    fun aFileCannotAskForAllTheMemory() {
        val head = File(folder.path, "vault.json")
        listOf("memory" to 2_000_000, "rounds" to 1_000, "lanes" to 0, "memory" to 8).forEach { (name, value) ->
            val json = JSONObject(head.readText())
            head.writeText(JSONObject(json.toString()).also { it.getJSONObject("argon2").put(name, value) }.toString())
            assertThrows(Damaged::class.java) { folder.unlock(SECRET) }
            head.writeText(json.toString())
        }
        assertArrayEquals(master, folder.unlock(SECRET))
    }

    /** The same cases as in backend/tests/test_vault.py. */
    @Test
    fun namesAreSafeToSave() {
        mapOf("../../etc/passwd" to ".._.._etc_passwd", "C:\\a.txt" to "C__a.txt", "" to "_", ".." to "_", "con.txt" to "_con.txt", "a. " to "a", "invoice\u202efdp.exe" to "invoice_fdp.exe", "\ud800a" to "?a")
            .forEach { (given, kept) -> assertEquals(kept, safeName(given)) }
        safeName("x".repeat(300) + ".pdf").run { assertTrue(length == 200 && endsWith(".pdf")) }
    }

    /**
     * At the real cost, with a file whose copy scripts/test-android.sh then opens with the program of the laptop. That is the proof that
     * both speak the same format.
     */
    @Test
    @Config(sdk = [28])
    fun writesACopyForTheLaptop() {
        val real = VaultFolder(File(place.root, "real"))
        val (key, code) = real.create(SECRET)
        listOf("Große Reise – سفر.txt" to 5, "zwei.txt" to VaultFolder.CHUNK + 3, "leer.txt" to 0).forEach { (name, size) ->
            real.add(key, name, "text/plain", ByteArrayInputStream(ByteArray(size) { (it % 251).toByte() }))
        }
        assertArrayEquals(key, real.unlock(SECRET))
        val copy = ByteArrayOutputStream().also { real.copyTo(it) }.toByteArray()
        assertEquals(4, ZipInputStream(copy.inputStream()).use { z -> generateSequence { z.nextEntry }.count() })
        System.getenv("SENTINEL_TEST_VAULT")?.let { dir ->
            File(dir, "phone.zip").writeBytes(copy)
            File(dir, "code").writeText(code)
        }
    }
}
