package app.sentinelx.agent

import java.io.EOFException
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.text.Normalizer
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit
import java.util.Base64
import java.util.Locale
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONException
import org.json.JSONObject

/** Something the owner should read. */
open class VaultException(message: String) : Exception(message)
class WrongSecret(message: String) : VaultException(message)
class Damaged(message: String) : VaultException(message)

/** The vault was locked while something was still running. */
class Stopped : VaultException("Stopped.")

/** A file in the vault. Without a name its description cannot be read. */
class VaultItem(val id: String, val name: String?, val size: Long?, val type: String?, val addedAt: Long?, val damaged: Boolean, val key: ByteArray = ByteArray(0))

/** How much work each guess of a password is. [memory] is in KiB. */
data class Cost(val memory: Int, val rounds: Int, val lanes: Int) {
    companion object {
        /** The second choice of RFC 9106, for devices without much memory. The laptop uses four times the memory. */
        val PHONE = Cost(64 * 1024, 3, 4)
    }
}

/**
 * The encrypted vault of the phone: a folder in the same format as the one of the laptop, so that the laptop can open a copy when the phone
 * is gone. See docs/PROJECT_ARCHITECTURE.md and backend/sentinel_backend/services/vault.py.
 *
 *     vault.json      the master key, encrypted twice: with the password, and with the recovery code
 *     <id>.sealed     one file: magic, sealed description (name, type, size, own key), sealed content
 */
class VaultFolder(val path: File, private val cost: Cost = Cost.PHONE) {
    private val head get() = File(path, "vault.json")

    private fun sealed() = path.listFiles().orEmpty().filter { SEALED.matches(it.name) }

    /** Also when only files are left, so that no new vault is ever made on top of them. */
    val exists: Boolean get() = head.isFile || sealed().isNotEmpty()

    /** Returns the master key and the recovery code. */
    fun create(password: String): Pair<ByteArray, String> {
        if (exists) throw VaultException("There is already a vault.")
        path.mkdirs()
        val master = random(32)
        return master to writeHead(hex(random(16)), master, password)
    }

    fun unlock(secret: String, recovery: Boolean = false): ByteArray {
        val head = readHead()
        val slot = if (recovery) "recovery" else "password"
        return whole {
            val cost = head.getJSONObject("argon2").run { Cost(getInt("memory"), getInt("rounds"), getInt("lanes")) }
            if (cost.lanes !in 1..16 || cost.rounds !in 1..16 || cost.memory !in 8 * cost.lanes..MAX_MEMORY) throw Damaged(HEAD_DAMAGED)
            val box = head.getJSONObject(slot)
            fun part(name: String) = Base64.getDecoder().decode(box.getString(name))
            val key = stretch(if (recovery) cleanCode(secret) else normal(secret), part("salt"), cost)
            try {
                gcm(Cipher.DECRYPT_MODE, key, part("nonce"), "${head.getString("id")}:$slot".toByteArray()).doFinal(part("key"))
            } catch (_: AEADBadTagException) {
                throw WrongSecret(if (recovery) "That recovery code is not correct." else "That vault password is not correct.")
            } finally {
                key.fill(0)
            }
        }
    }

    /** Returns a new recovery code. The old password and the old code stop working here. */
    fun changePassword(master: ByteArray, password: String): String = writeHead(readHead().getString("id"), master, password)

    private fun readHead(): JSONObject {
        if (!head.isFile) throw Damaged("The file with the key of this vault is gone. Bring back a copy of the vault.")
        return checkHead(head.readText())
    }

    private fun writeHead(id: String, master: ByteArray, password: String): String {
        val code = newRecoveryCode()
        fun wrap(secret: String, slot: String): JSONObject {
            val (salt, nonce) = random(16) to random(NONCE)
            val key = stretch(secret, salt, cost)
            val box = gcm(Cipher.ENCRYPT_MODE, key, nonce, "$id:$slot".toByteArray()).doFinal(master)
            key.fill(0)
            return JSONObject().put("salt", base64(salt)).put("nonce", base64(nonce)).put("key", base64(box))
        }
        val json = JSONObject().put("format", FORMAT).put("id", id)
            .put("argon2", JSONObject().put("memory", cost.memory).put("rounds", cost.rounds).put("lanes", cost.lanes))
            .put("password", wrap(normal(password), "password")).put("recovery", wrap(cleanCode(code), "recovery"))
        val part = File(path, "vault.json.part")
        part.outputStream().use {
            it.write(json.toString(1).toByteArray())
            it.fd.sync()
        }
        Files.move(part.toPath(), head.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        return code
    }

    /** Files that were being added when the app stopped. */
    fun clearLeftovers() {
        path.listFiles().orEmpty().filter { it.name.endsWith(".part") }.forEach(File::delete)
        incoming.deleteRecursively()
    }

    private fun describe(master: ByteArray, file: File): VaultItem {
        val id = file.name.substringBefore(".")
        return try {
            val start = ByteArray(HEADER)
            file.inputStream().use { if (it.fill(start) < HEADER) throw EOFException() }
            if (!start.copyOf(MAGIC.size).contentEquals(MAGIC)) throw EOFException()
            val nonce = start.copyOfRange(MAGIC.size, MAGIC.size + NONCE)
            val d = JSONObject(gcm(Cipher.DECRYPT_MODE, master, nonce, MAGIC + id.toByteArray()).doFinal(start, MAGIC.size + NONCE, DESCRIPTION + TAG).decodeToString())
            val size = d.getLong("size")
            VaultItem(
                id, d.getString("name"), size, d.getString("type"), OffsetDateTime.parse(d.getString("added_at")).toInstant().toEpochMilli(),
                damaged = file.length() != storedSize(size), key = Base64.getDecoder().decode(d.getString("key")),
            )
        } catch (e: Exception) {
            if (e is java.io.IOException || e is GeneralSecurityException || e is JSONException || e is IllegalArgumentException || e is java.time.DateTimeException) VaultItem(id, null, null, null, null, true)
            else throw e
        }
    }

    fun items(master: ByteArray): List<VaultItem> =
        sealed().map { describe(master, it) }.sortedWith(compareBy({ it.name == null }, { it.name?.lowercase() }, { it.id }))

    /** Encrypts a file while it is read. It appears in the vault only once it is complete. [progress] gets the bytes so far. */
    fun add(master: ByteArray, name: String, type: String, input: InputStream, stopped: () -> Boolean = { false }, progress: (Long) -> Unit = {}): VaultItem {
        val id = hex(random(16))
        val key = random(32)
        val part = File(path, "$id.part")
        try {
            RandomAccessFile(part, "rw").use { out ->
                out.write(ByteArray(HEADER))
                var piece = ByteArray(CHUNK)
                var next = ByteArray(CHUNK)
                var filled = input.fill(piece)
                var number = 0L
                var size = 0L
                do {
                    // One piece is read ahead, because the last one is marked.
                    val ahead = if (filled < CHUNK) 0 else input.fill(next)
                    size += filled
                    if (size > MAX_FILE) throw VaultException("This file is larger than 2 GB.")
                    out.write(gcm(Cipher.ENCRYPT_MODE, key, nonce(number++, last = ahead == 0)).doFinal(piece, 0, filled))
                    progress(size)
                    if (stopped()) throw Stopped()
                    piece = next.also { next = piece }
                    filled = ahead
                } while (ahead > 0)
                piece.fill(0)
                next.fill(0)
                val about = JSONObject().put("name", safeName(name)).put("type", type.take(100)).put("size", size)
                    .put("added_at", OffsetDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS).format(WHEN)).put("key", base64(key))
                val text = about.toString().toByteArray()
                check(text.size <= DESCRIPTION)
                val start = random(NONCE)
                out.seek(0)
                out.write(MAGIC + start + gcm(Cipher.ENCRYPT_MODE, master, start, MAGIC + id.toByteArray()).doFinal(text.copyOf(DESCRIPTION).also { it.fill(' '.code.toByte(), text.size) }))
                out.fd.sync()
            }
            val done = File(path, "$id.sealed")
            Files.move(part.toPath(), done.toPath(), StandardCopyOption.ATOMIC_MOVE)
            return describe(master, done)
        } finally {
            key.fill(0)
            part.delete()
        }
    }

    /** Writes the content, piece by piece. Each piece is checked before it is handed out. */
    fun read(item: VaultItem, out: OutputStream, stopped: () -> Boolean = { false }) {
        val size = item.size
        if (item.damaged || size == null) throw Damaged(FILE_DAMAGED)
        val pieces = pieces(size)
        val buffer = ByteArray(CHUNK + TAG)
        File(path, "${item.id}.sealed").inputStream().use { input ->
            input.fill(ByteArray(HEADER))
            for (n in 0 until pieces) {
                if (stopped()) throw Stopped()
                val filled = input.fill(buffer)
                val plain = try {
                    gcm(Cipher.DECRYPT_MODE, item.key, nonce(n, n == pieces - 1)).doFinal(buffer, 0, filled)
                } catch (_: GeneralSecurityException) {
                    throw Damaged(FILE_DAMAGED)
                }
                out.write(plain)
                plain.fill(0)
            }
        }
    }

    fun delete(item: VaultItem) {
        if (!File(path, "${item.id}.sealed").delete()) throw VaultException("The file could not be deleted.")
    }

    /** Everything, for good. */
    fun destroy() {
        path.deleteRecursively()
    }

    /** The whole vault in one file, as encrypted as it is here. Returns the number of files. */
    fun copyTo(out: OutputStream): Int {
        readHead()
        val files = sealed()
        ZipOutputStream(out.buffered(CHUNK)).use { zip ->
            // What is encrypted cannot be made smaller.
            zip.setLevel(Deflater.NO_COMPRESSION)
            (listOf(head) + files).forEach { file ->
                zip.putNextEntry(ZipEntry("$COPY_FOLDER/${file.name}"))
                file.inputStream().use { it.copyTo(zip, CHUNK) }
                zip.closeEntry()
            }
        }
        return files.size
    }

    private val incoming get() = File(path.parentFile, "${path.name}-incoming")

    /** Brings back a copy, only where there is no vault. The names inside are not trusted. */
    fun bringBack(copy: InputStream): Int {
        if (exists) throw VaultException("There is already a vault.")
        incoming.deleteRecursively()
        incoming.mkdirs()
        try {
            var files = 0
            ZipInputStream(copy.buffered(CHUNK)).use { zip ->
                generateSequence { zip.nextEntry }.forEach { entry ->
                    val name = entry.name.substringAfterLast('/')
                    if (name == "vault.json") {
                        val text = ByteArray(MAX_HEAD + 1).let { it.copyOf(zip.fill(it)) }
                        if (text.size > MAX_HEAD) throw Damaged(HEAD_DAMAGED)
                        checkHead(text.decodeToString())
                        File(incoming, name).writeBytes(text)
                    } else if (SEALED.matches(name)) {
                        File(incoming, name).outputStream().use {
                            zip.copyTo(it, CHUNK)
                            it.fd.sync()
                        }
                        files++
                    }
                }
            }
            if (!File(incoming, "vault.json").isFile) throw VaultException("This file is not a copy of a vault.")
            path.deleteRecursively()
            Files.move(incoming.toPath(), path.toPath(), StandardCopyOption.ATOMIC_MOVE)
            return files
        } finally {
            incoming.deleteRecursively()
        }
    }

    private fun checkHead(text: String): JSONObject = whole {
        val json = JSONObject(text)
        val format = json.getInt("format")
        if (format == 1) throw VaultException("This vault was made on a computer, and takes more memory than an app may use. Open it on a computer.")
        if (format != FORMAT) throw VaultException("This vault was made by a newer version of SENTINEL X.")
        json.apply { getString("id") }
    }

    private inline fun <T> whole(block: () -> T): T = try {
        block()
    } catch (_: JSONException) {
        throw Damaged(HEAD_DAMAGED)
    } catch (_: IllegalArgumentException) {
        throw Damaged(HEAD_DAMAGED)
    } catch (_: GeneralSecurityException) {
        throw Damaged(HEAD_DAMAGED)
    }

    companion object {
        const val COPY_FOLDER = "sentinel-phone-vault"
        const val MAX_FILE = 2L * 1024 * 1024 * 1024
        internal const val CHUNK = 1024 * 1024

        /** Format 1 is the laptop's own, with a fixed cost. This one says how much work a guess is. */
        private const val FORMAT = 2
        private const val NONCE = 12
        private const val TAG = 16

        /** Always the same size, so that the size of a file does not tell how long its name is. */
        private const val DESCRIPTION = 4096
        private const val MAX_HEAD = 64 * 1024
        private const val MAX_MEMORY = 128 * 1024
        private const val HEAD_DAMAGED = "The file with the key of this vault is damaged. Bring back a copy of the vault."
        private const val FILE_DAMAGED = "This file is damaged and cannot be decrypted."
        private val MAGIC = "SXVAULT1".toByteArray()
        private val HEADER = MAGIC.size + NONCE + DESCRIPTION + TAG
        private val SEALED = Regex("[0-9a-f]{32}\\.sealed")
        private val WHEN = java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ssxxx", Locale.ROOT)
        private const val CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
        private val RANDOM = SecureRandom()

        private fun random(size: Int) = ByteArray(size).also(RANDOM::nextBytes)
        private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(Locale.ROOT, it) }
        private fun base64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
        private fun normal(text: String) = Normalizer.normalize(text, Normalizer.Form.NFKC)
        private fun pieces(size: Long) = maxOf(1, (size + CHUNK - 1) / CHUNK)
        private fun storedSize(size: Long) = HEADER + size + pieces(size) * TAG

        /** Each file has its own key, so counting is safe. The mark at the end shows a cut file. */
        private fun nonce(number: Long, last: Boolean) = ByteArray(NONCE).also {
            for (i in 0 until 8) it[NONCE - 2 - i] = (number shr (8 * i)).toByte()
            it[NONCE - 1] = if (last) 1 else 0
        }

        private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, about: ByteArray? = null) = Cipher.getInstance("AES/GCM/NoPadding").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG * 8, nonce))
            about?.let(::updateAAD)
        }

        private fun stretch(secret: String, salt: ByteArray, cost: Cost) = ByteArray(32).also {
            val how = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id).withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withMemoryAsKB(cost.memory).withIterations(cost.rounds).withParallelism(cost.lanes).withSalt(salt).build()
            Argon2BytesGenerator().apply { init(how) }.generateBytes(secret.toByteArray(), it)
        }

        /** 160 bits, in groups that can be copied by hand. */
        private fun newRecoveryCode() = String(CharArray(32) { CODE_ALPHABET[RANDOM.nextInt(CODE_ALPHABET.length)] }).chunked(4).joinToString("-")

        private fun cleanCode(code: String) =
            code.uppercase(Locale.ROOT).filterNot { it.isWhitespace() || it == '-' }.replace('O', '0').replace('I', '1').replace('L', '1')
    }
}

/** Reads until the buffer is full or nothing is left. Returns how much was read. */
private fun InputStream.fill(buffer: ByteArray): Int {
    var filled = 0
    while (filled < buffer.size) {
        val n = read(buffer, filled, buffer.size - filled)
        if (n < 0) break
        filled += n
    }
    return filled
}

// What Windows does not allow in a name, and characters that are invisible or turn the text around.
private val FORBIDDEN = Regex("[<>:\"/\\\\|?*\\u0000-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069]")
private val DEVICE = Regex("(con|prn|aux|nul|com\\d|lpt\\d)(\\..*)?", RegexOption.IGNORE_CASE)

/** A name that can be saved on Windows, Linux and a phone, and says what it looks like. */
fun safeName(given: String): String {
    var name = FORBIDDEN.replace(Normalizer.normalize(given, Normalizer.Form.NFC), "_").trim().trimEnd('.', ' ')
    if (name.length > 200) {
        val end = name.substringAfterLast('.', "").let { if (it.length in 1..20) ".$it" else "" }
        name = name.take(200 - end.length) + end
    }
    // Half of a character that was cut in two cannot be written as text.
    name = name.toByteArray().decodeToString()
    return if (name.isEmpty() || DEVICE.matches(name)) "_$name" else name
}
