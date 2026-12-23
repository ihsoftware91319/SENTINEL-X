package app.sentinelx.agent

import android.app.KeyguardManager
import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.os.ParcelFileDescriptor
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.Socket
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The guard on a real Android system, with a real screen lock, a dark screen and the emulator's motion
 * sensor. The emulator turns that sensor when its console is told to. scripts/test-emulator.sh gives the
 * console's password.
 */
@RunWith(AndroidJUnit4::class)
class GuardOnDeviceTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val state = WatchState(context)
    private val keyguard = context.getSystemService(KeyguardManager::class.java)
    private val phase get() = WatchService.now.value.phase
    private val password = InstrumentationRegistry.getArguments().getString("console").orEmpty()

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command))
            .use { it.readBytes().decodeToString() }

    /** 10.0.2.2 is the computer that runs the emulator. */
    private fun lie(force: String) = Socket("10.0.2.2", 5554).use { socket ->
        val answers = socket.getInputStream().bufferedReader()
        fun ok() = generateSequence { answers.readLine() }.first { it.startsWith("OK") || it.startsWith("KO") }.let { check(it.startsWith("OK")) { it } }
        fun say(text: String) = socket.getOutputStream().write("$text\r\n".toByteArray())
        ok()
        say("auth $password")
        ok()
        say("sensor set acceleration $force")
        ok()
    }

    @After
    fun unlockForGood() {
        if (password.isEmpty()) return
        WatchService.turnOff(context)
        unlock()
        shell("locksettings clear --old 1234")
    }

    private fun unlock() {
        shell("input keyevent KEYCODE_WAKEUP")
        shell("wm dismiss-keyguard")
        Thread.sleep(1_500)
        if (keyguard.isDeviceLocked) {
            shell("input text 1234")
            shell("input keyevent KEYCODE_ENTER")
        }
    }

    @Test
    fun guardsInTheDarkUntilItIsUnlocked() {
        assumeTrue("needs scripts/test-emulator.sh", password.isNotEmpty())
        shell("locksettings set-pin 1234")
        lie("0:9.81:0")
        context.startActivity(Intent(context, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        assertFalse(state.on)
        val answered = testSensors(context)
        assertTrue("$answered", answered.getValue("accelerometer") > 5)

        WatchService.turnOn(context)
        waitUntil("the watch") { WatchService.now.value.running }
        WatchService.guard(context)
        waitUntil("waiting") { phase == Phase.WAITING }
        shell("input keyevent KEYCODE_SLEEP")
        waitUntil("the lock") { keyguard.isDeviceLocked }
        waitUntil("the guard") { phase == Phase.GUARDING }
        // Long enough to see that the sensor keeps answering with the screen off.
        Thread.sleep(GuardSteps.SILENCE + 5_000)
        assertEquals(Phase.GUARDING, phase)
        assertFalse(WatchService.now.value.blind)
        val shown = context.getSystemService(NotificationManager::class.java).activeNotifications
        assertTrue("never in secret", shown.any { it.id == 2 && it.isOngoing })

        lie("6.9:6.9:0")
        waitUntil("the warning") { phase == Phase.WARNING }
        waitUntil("the alarm") { phase == Phase.ALARM }
        waitUntil("the record") { History.of(context).events().any { it.rule == "theft.moved" } }

        unlock()
        waitUntil("the end") { phase == Phase.OFF }
        assertNull(state.guard)
        assertEquals("unlocked", state.last!!.ended)
        assertEquals(1, state.last!!.alarms)
        waitUntil("the unlock as a sign") { estimate(state.signals, System.currentTimeMillis()).holder == Holder.LIKELY }
        assertNotNull(Probes(context, null).detect().single { it.key == "theft.guard" }.data.getJSONObject("last"))
    }

    private fun waitUntil(what: String, done: () -> Boolean) {
        val deadline = System.nanoTime() + 60_000_000_000
        while (!done()) {
            check(System.nanoTime() < deadline) { "$what did not happen, phase $phase, locked ${keyguard.isDeviceLocked}" }
            Thread.sleep(200)
        }
    }
}
