package app.sentinelx.agent

import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * On a real Android system: its keystore, database, app list, notifications and background work.
 * scripts/test-emulator.sh starts it together with a real backend.
 */
@RunWith(AndroidJUnit4::class)
class OnDeviceTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val history = History.of(context)
    private val spy = InstrumentationRegistry.getInstrumentation().context.packageName

    @Test
    fun protectsItselfAndCatchesUpOnce() {
        val given = InstrumentationRegistry.getArguments()
        val server = given.getString("server").orEmpty()
        assumeTrue("needs scripts/test-emulator.sh", server.isNotEmpty())

        // 1. Without any computer: the background work runs by itself, finds things and alerts.
        val reporter = Reporter(context)
        assertNull(reporter.state.enrollment)
        CheckWorker.schedule(context)
        waitUntil("the background check") { history.checked() != null }
        waitUntil("the alert") { history.toAlert().isEmpty() }
        val checked = history.checked()!!
        assertEquals(emptyList<String>(), checked.missing)
        val rules = history.events().associateBy { it.rule }
        assertEquals("app:$spy", "app:${rules.getValue("app.hidden").app}")
        assertTrue("adb is on, and so is the check for it", "phone.usb_debugging" in rules)
        assertTrue("an emulator has no lock", "phone.no_lock" in rules)
        // Android lists a notification a moment after the app has handed it over.
        val shown = { context.getSystemService(NotificationManager::class.java).activeNotifications.count { it.id == 1 } }
        waitUntil("the notification") { shown() > 0 }
        assertEquals(1, shown())
        val found = history.events().size
        assertEquals(found, history.waitingCount())

        // 2. Enrolling with a key made in this system's own keystore.
        val pin = fetchFingerprint(server)
        assertEquals(given.getString("pin"), pin)
        reporter.enroll(server, pin, given.getString("code").orEmpty())
        val enrollment = reporter.state.enrollment!!

        // 3. Away from home: checks go on, everything waits.
        reporter.state.enrollment = enrollment.copy(server = "https://10.0.2.2:1")
        Guard(context).check()
        assertThrows(IOException::class.java) { reporter.report() }
        assertNotNull(reporter.state.lastReport?.error)
        assertEquals(found, history.waitingCount())

        // 4. Back again, and then reporting the same things once more.
        reporter.move(server)
        repeat(2) {
            Guard(context).check()
            reporter.report()
            assertEquals(0, history.waitingCount())
        }
        assertNull(reporter.state.lastReport?.error)

        // 5. The router gave the computer another address: the phone finds it, but only on the network where it was.
        val moved = reporter.state.enrollment!!.copy(server = server.replace("10.0.2.2", "10.0.2.77"))
        reporter.state.enrollment = moved
        assertThrows(IOException::class.java) { Reporter(context) { neighbours("192.168.7.5", 24).first }.report(eager = true) }
        assertEquals(moved, reporter.state.enrollment)
        Reporter(context) { neighbours("10.0.2.15", 24).first }.report()
        assertEquals(server, reporter.state.enrollment!!.server)
        assertNull(reporter.state.lastReport?.error)
        wifiNeighbours() // Android must allow the question.

        assertEquals("nothing twice on the phone", found, history.events().size)
    }

    private fun waitUntil(what: String, done: () -> Boolean) {
        val deadline = System.nanoTime() + 60_000_000_000
        while (!done()) {
            check(System.nanoTime() < deadline) { "$what did not happen" }
            Thread.sleep(200)
        }
    }
}
