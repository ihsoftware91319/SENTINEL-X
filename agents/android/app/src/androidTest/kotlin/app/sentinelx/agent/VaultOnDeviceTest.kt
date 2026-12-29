package app.sentinelx.agent

import android.content.Context
import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import android.os.SystemClock
import androidx.lifecycle.ViewModelProvider
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The vault with the encryption and the memory limits of a real Android, and what it costs. Afterwards scripts/test-emulator.sh opens the
 * saved copy with the program of the laptop, and goes through the screens in the release build.
 */
@RunWith(AndroidJUnit4::class)
class VaultOnDeviceTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private lateinit var model: VaultModel

    private fun say(text: String) = InstrumentationRegistry.getInstrumentation().sendStatus(0, Bundle().apply { putString("vault", text) })

    private fun waitFor(what: String, true_: (VaultView) -> Boolean): Long {
        val from = SystemClock.elapsedRealtime()
        while (!true_(model.view.value)) {
            check(SystemClock.elapsedRealtime() < from + 120_000) { "$what: never. ${model.view.value.run { "$door $doing $error" }}" }
            Thread.sleep(20)
        }
        return SystemClock.elapsedRealtime() - from
    }

    private fun press(key: String) = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand("input keyevent $key").close()

    @Test
    fun keepsFilesOnRealAndroid() {
        val screen = ActivityScenario.launch(MainActivity::class.java)
        screen.onActivity { model = ViewModelProvider(it)[VaultModel::class.java] }
        waitFor("no vault yet") { it.door == Door.NONE }
        model.make("a password for the vault")
        say("Made in ${waitFor("the code") { it.code != null }} ms, memory of the app at most ${Runtime.getRuntime().maxMemory() shr 20} MB")
        model.written()
        waitFor("open") { it.door == Door.OPEN && it.doing == null }

        val large = File(context.cacheDir, "large.bin").apply { outputStream().use { out -> repeat(40) { n -> out.write(ByteArray(1 shl 20) { (it * 31 + n).toByte() }) } } }
        val photo = File(context.cacheDir, "photo.jpg").apply {
            outputStream().use { Bitmap.createBitmap(4_000, 3_000, Bitmap.Config.ARGB_8888).apply { eraseColor(0xFF7C3D2B.toInt()) }.compress(Bitmap.CompressFormat.JPEG, 90, it) }
        }
        model.add(listOf(Uri.fromFile(large)))
        say("40 MB stored in ${waitFor("stored") { it.items.size == 1 && it.doing == null }} ms")
        // Files without a provider have no type, so the picture goes in below the model.
        val folder = VaultFolder(File(context.noBackupFilesDir, "vault"))
        val key = folder.unlock("a password for the vault")
        photo.inputStream().use { folder.add(key, "photo.jpg", "image/jpeg", it) }
        model.look(folder.items(key).single { it.name == "photo.jpg" })
        say("A photo of 12 megapixels shown in ${waitFor("the picture") { it.picture != null }} ms")
        assertEquals(2_048, model.view.value.picture!!.image.width)

        val out = File(context.cacheDir, "back.bin")
        waitFor("idle") { it.doing == null }
        model.takeOut(folder.items(key).single { it.size == large.length() }, Uri.fromFile(out))
        waitFor("taken out") { it.note?.startsWith("Saved outside") == true && it.doing == null }
        assertTrue(large.readBytes().contentEquals(out.readBytes()))
        listOf(large, photo, out).forEach(File::delete)

        press("KEYCODE_SLEEP")
        waitFor("locked by the dark screen") { it.door == Door.LOCKED }
        model.view.value.run { assertTrue(items.isEmpty()); assertNull(picture) }
        press("KEYCODE_WAKEUP")
        model.open("not the password")
        waitFor("refused") { it.error != null && it.doing == null }
        assertEquals("That vault password is not correct.", model.view.value.error)
        model.open("a password for the vault")
        say("Opened in ${waitFor("open again") { it.door == Door.OPEN }} ms")
        waitFor("idle") { it.doing == null }
        model.saveCopy(Uri.fromFile(File(context.getExternalFilesDir(null), "phone-vault.zip")))
        waitFor("the copy") { it.note?.startsWith("Copy saved, with 2 files") == true }
        screen.close()
    }
}
