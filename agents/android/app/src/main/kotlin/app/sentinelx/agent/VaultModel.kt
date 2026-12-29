package app.sentinelx.agent

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Bitmap
import android.graphics.ImageDecoder
import android.net.Uri
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.system.ErrnoException
import android.system.OsConstants
import androidx.annotation.VisibleForTesting
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.ByteBuffer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

enum class Door { UNKNOWN, NONE, LOCKED, OPEN }

/** What is going on now. [part] is from 0 to 1, if that is known. */
data class Doing(val text: String, val part: Float? = null)

class Picture(val name: String, val image: Bitmap)

data class VaultView(
    val door: Door = Door.UNKNOWN,
    val items: List<VaultItem> = emptyList(),
    val doing: Doing? = null,
    val error: String? = null,
    val note: String? = null,
    /** Shown until the owner has written it down, and stored nowhere. */
    val code: String? = null,
    val picture: Picture? = null,
    /** The owner left before saying that the code is on paper. Then only a new one helps. */
    val codeMissed: Boolean = false,
    /** When a copy was last saved, and whether the vault changed since. */
    val copiedAt: Long? = null,
    val changed: Boolean = false,
)

/**
 * The vault while the app runs. The key is only in memory, and only while the vault is on the screen: it is forgotten when the owner
 * leaves the page or the app, when the screen goes dark, and after three minutes without use.
 */
class VaultModel(app: Application) : AndroidViewModel(app) {
    private val folder = VaultFolder(File(app.noBackupFilesDir, "vault"), cost)
    private val prefs = app.getSharedPreferences("vault", Context.MODE_PRIVATE)
    private val state = MutableStateFlow(VaultView())
    val view = state.asStateFlow()

    /** One thing after the other, so that nothing reads what is being written. */
    private val line = Dispatchers.IO.limitedParallelism(1)
    private var master: ByteArray? = null

    /** Counts how often it was locked. Work that began before does not go on. */
    @Volatile private var turn = 0
    private var usedAt = 0L

    /** The owner is choosing a file in another app and comes back. */
    private var choosing = false

    private val dark = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = lock()
    }

    init {
        // Only Android itself can send this.
        ContextCompat.registerReceiver(app, dark, IntentFilter(Intent.ACTION_SCREEN_OFF), ContextCompat.RECEIVER_EXPORTED)
        viewModelScope.launch(line) {
            folder.clearLeftovers()
            state.update { it.copy(door = if (folder.exists) Door.LOCKED else Door.NONE, copiedAt = prefs.getLong("copied", 0).takeIf { at -> at > 0 }, changed = prefs.getBoolean("changed", false), codeMissed = prefs.getBoolean("unwritten", false)) }
        }
        viewModelScope.launch {
            while (true) {
                delay(1_000)
                if (state.value.door == Door.OPEN && state.value.doing == null && now() - usedAt >= IDLE_MS) lock()
            }
        }
    }

    override fun onCleared() {
        forget()
        getApplication<Application>().unregisterReceiver(dark)
    }

    private fun forget() = synchronized(this) {
        turn++
        master?.fill(0)
        master = null
    }

    fun lock() {
        forget()
        choosing = false
        state.update { if (it.door == Door.OPEN) it.copy(door = Door.LOCKED, items = emptyList(), picture = null, code = null, note = null, error = null) else it.copy(picture = null, code = null, note = null) }
    }

    /** The app went out of sight. Only the owner's own choice of a file is a reason to stay open. */
    fun left() {
        if (!choosing) lock()
    }

    /** Android may have held the clock still while another app was in front. */
    fun returned() {
        if (state.value.door == Door.OPEN && state.value.doing == null && now() - usedAt >= IDLE_MS) lock()
    }

    fun choosing() {
        choosing = true
        usedAt = now()
    }

    fun noChooser() {
        choosing = false
        state.update { it.copy(error = "This phone has no app for choosing files.") }
    }

    private fun openWith(key: ByteArray, begun: Int) {
        val items = folder.items(key)
        synchronized(this) {
            // The owner left while the password was being checked.
            if (turn != begun) {
                key.fill(0)
                throw Stopped()
            }
            master = key
            usedAt = now()
            state.update { it.copy(door = Door.OPEN, items = items) }
        }
    }

    /** Runs [block] in line. Of what went wrong the owner gets a sentence, and never the name of a file in a log. */
    private fun work(text: String, block: (begun: Int) -> Unit) {
        if (state.value.doing != null) return
        val begun = turn
        state.update { it.copy(doing = Doing(text), error = null, note = null) }
        viewModelScope.launch(line) {
            val error = try {
                block(begun)
                null
            } catch (_: Stopped) {
                null
            } catch (e: VaultException) {
                e.message
            } catch (e: IOException) {
                if (e.full) "The storage of this phone is full, so nothing was changed." else "Android could not read or write this file. (${e.javaClass.simpleName})"
            } catch (_: OutOfMemoryError) {
                "Not enough memory is free for this. Close other apps and try again."
            } catch (e: Exception) {
                "Something went wrong: ${e.javaClass.simpleName}"
            }
            if (turn == begun) usedAt = now()
            state.update { it.copy(doing = null, error = error) }
        }
    }

    /** The same for what needs the open vault. It works with a copy of the key, because locking wipes the key at once. */
    private fun inside(text: String, block: (key: ByteArray, stopped: () -> Boolean) -> Unit) = work(text) { begun ->
        val key = synchronized(this) { master?.copyOf() } ?: throw VaultException("The vault locked itself in the meantime. Open it and try again.")
        try {
            block(key) { turn != begun }
        } finally {
            key.fill(0)
        }
    }

    private fun changed(yes: Boolean) {
        prefs.edit().putBoolean("changed", yes).apply { if (!yes) putLong("copied", System.currentTimeMillis()) }.apply()
        state.update { it.copy(changed = yes, copiedAt = if (yes) it.copiedAt else System.currentTimeMillis()) }
    }

    /** Shows the list again, unless the vault was locked meanwhile. */
    private fun refresh(key: ByteArray, stopped: () -> Boolean) {
        val items = folder.items(key)
        synchronized(this) { if (!stopped()) state.update { it.copy(items = items) } }
    }

    fun make(password: String) = work("Making the vault. This takes some seconds…") { begun ->
        val (key, code) = folder.create(password)
        unwritten(true)
        changed(true)
        state.update { it.copy(door = Door.LOCKED) }
        openWith(key, begun)
        hand(code, begun)
    }

    fun open(password: String) = work("Checking the password…") { begun -> openWith(folder.unlock(password), begun) }

    /** With the vault password, or with the recovery code. */
    fun replacePassword(secret: String, recovery: Boolean, password: String) = work(if (recovery) "Checking the code…" else "Changing the password…") { begun ->
        val key = folder.unlock(secret, recovery)
        if (turn != begun) throw Stopped()
        val code = folder.changePassword(key, password)
        unwritten(true)
        changed(true)
        openWith(key, begun)
        hand(code, begun)
    }

    private fun hand(code: String, begun: Int) = synchronized(this) { if (turn == begun) state.update { it.copy(code = code) } }

    /** Kept, because the app can end while the code is on the screen. */
    private fun unwritten(yes: Boolean) {
        prefs.edit().putBoolean("unwritten", yes).apply()
        state.update { it.copy(codeMissed = yes) }
    }

    fun written() {
        unwritten(false)
        state.update { it.copy(code = null) }
    }

    fun closePicture() {
        usedAt = now()
        state.update { it.copy(picture = null) }
    }

    fun add(files: List<Uri>) {
        choosing = false
        if (files.isEmpty()) return
        inside("Encrypting…") { key, stopped ->
            var stored = 0
            val failed = mutableListOf<String>()
            files.forEachIndexed { i, file ->
                val (name, size) = nameAndSize(file)
                val which = if (files.size == 1) "Encrypting" else "Encrypting ${i + 1} of ${files.size}"
                state.update { it.copy(doing = Doing("$which…", size?.let { 0f })) }
                try {
                    val resolver = getApplication<Application>().contentResolver
                    val input = resolver.openInputStream(file) ?: throw IOException("empty")
                    input.use {
                        folder.add(key, name, resolver.getType(file) ?: "application/octet-stream", it, stopped) { so ->
                            if (size != null && size > 0) state.update { v -> v.copy(doing = Doing("$which…", (so.toFloat() / size).coerceAtMost(1f))) }
                        }
                    }
                    stored++
                    changed(true)
                    refresh(key, stopped)
                } catch (e: Stopped) {
                    throw e
                } catch (e: Exception) {
                    // A provider of files may throw anything. The others are still tried.
                    if (e is IOException && e.full) throw VaultException("The storage of this phone is full. $stored of ${files.size} stored.")
                    failed += "$name: ${if (e is VaultException) e.message else "it could not be read (${e.javaClass.simpleName})."}"
                }
            }
            if (stored > 0) state.update { it.copy(note = "$stored stored, encrypted. The ${if (stored == 1) "original is" else "originals are"} still where ${if (stored == 1) "it was" else "they were"}, unencrypted. Take one out of the vault first to see that it is fine, then delete the original yourself.") }
            if (failed.isNotEmpty()) throw VaultException("Not stored. ${failed.joinToString(" ")}")
        }
    }

    private fun nameAndSize(file: Uri): Pair<String, Long?> = try {
        getApplication<Application>().contentResolver.query(file, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use {
            if (!it.moveToFirst()) null else (it.getString(0) ?: "file") to (if (it.isNull(1)) null else it.getLong(1))
        }
    } catch (_: Exception) {
        null
    } ?: ("file" to null)

    /** Only in memory. No readable copy reaches the storage of the phone. */
    fun look(item: VaultItem) = inside("Decrypting…") { key, stopped ->
        val size = item.size ?: 0
        if (size > MAX_PICTURE) throw VaultException("This picture is too large to show here. Take it out instead.")
        val bytes = ByteArray(size.toInt())
        folder.read(item, object : OutputStream() {
            var at = 0
            override fun write(b: Int) { bytes[at++] = b.toByte() }
            override fun write(b: ByteArray, from: Int, n: Int) { b.copyInto(bytes, at, from, from + n); at += n }
        }, stopped)
        val image = try {
            ImageDecoder.decodeBitmap(ImageDecoder.createSource(ByteBuffer.wrap(bytes))) { decoder, info, _ ->
                decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                val most = maxOf(info.size.width, info.size.height)
                if (most > SHOWN) decoder.setTargetSize(maxOf(1, info.size.width * SHOWN / most), maxOf(1, info.size.height * SHOWN / most))
            }
        } catch (_: IOException) {
            throw VaultException("Android cannot show this kind of picture. Take it out instead.")
        } finally {
            bytes.fill(0)
        }
        synchronized(this) { if (!stopped()) state.update { it.copy(picture = Picture(item.name.orEmpty(), image)) } }
    }

    fun takeOut(item: VaultItem, target: Uri?) {
        choosing = false
        if (target == null) return
        inside("Decrypting…") { _, stopped ->
            write(target) { folder.read(item, it, stopped) }
            state.update { if (stopped()) it else it.copy(note = "Saved outside the vault, readable by anyone who has the phone. Delete it there when you are done with it.") }
        }
    }

    fun delete(item: VaultItem) = inside("Deleting…") { key, stopped ->
        folder.delete(item)
        changed(true)
        refresh(key, stopped)
    }

    /** Also works while the vault is locked, because the copy is as encrypted as the vault. */
    fun saveCopy(target: Uri?) {
        choosing = false
        if (target == null) return
        work("Saving the copy…") {
            var files = 0
            write(target) { files = folder.copyTo(it) }
            changed(false)
            state.update { it.copy(note = "Copy saved, with $files ${if (files == 1) "file" else "files"}, still encrypted. Keep it away from this phone, for example on your laptop.") }
        }
    }

    fun bringBack(copy: Uri?) {
        choosing = false
        if (copy == null) return
        work("Bringing the copy back…") {
            val input = getApplication<Application>().contentResolver.openInputStream(copy) ?: throw IOException("empty")
            val files = input.use(folder::bringBack)
            changed(false)
            unwritten(false)
            state.update { it.copy(door = Door.LOCKED, note = "The vault is back, with $files ${if (files == 1) "file" else "files"}. Open it with the password or the code from when the copy was made.") }
        }
    }

    /** For good. The screen asks first. */
    fun startOver() = work("Deleting the vault…") {
        lock()
        folder.destroy()
        prefs.edit().clear().apply()
        state.update { it.copy(door = Door.NONE, copiedAt = null, changed = false, codeMissed = false) }
    }

    /** A document that was only half written does not stay. */
    private fun write(target: Uri, block: (OutputStream) -> Unit) {
        val resolver = getApplication<Application>().contentResolver
        try {
            (resolver.openOutputStream(target, "w") ?: throw IOException("empty")).use(block)
        } catch (e: Throwable) {
            runCatching { DocumentsContract.deleteDocument(resolver, target) }
            throw e
        }
    }

    private val IOException.full get() = generateSequence<Throwable>(this) { it.cause }.any { (it as? ErrnoException)?.errno == OsConstants.ENOSPC }

    companion object {
        const val IDLE_MS = 3 * 60_000L
        private const val MAX_PICTURE = 48L * 1024 * 1024
        private const val SHOWN = 2_048

        /** Only the tests change these. */
        @VisibleForTesting internal var now: () -> Long = SystemClock::elapsedRealtime
        @VisibleForTesting internal var cost = Cost.PHONE
    }
}
