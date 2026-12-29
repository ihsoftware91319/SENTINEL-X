package app.sentinelx.agent

import android.content.Context
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.net.VpnService
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The names that apps ask for, on real Android with its real network. The yes to the VPN comes from scripts/test-emulator.sh. */
@RunWith(AndroidJUnit4::class)
class NamesOnDeviceTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val book get() = NamesService.now.value.book

    private fun say(text: String) = InstrumentationRegistry.getInstrumentation().sendStatus(0, Bundle().apply { putString("names", text) })

    private fun shell(command: String): String =
        ParcelFileDescriptor.AutoCloseInputStream(InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand(command)).use { it.readBytes().decodeToString() }

    /** Whether another program of the phone finds the name. The ping itself may fail, its first line needs the address. */
    private fun finds(name: String) = shell("ping -c 1 -W 1 $name").also { say("ping $name: ${it.lineSequence().firstOrNull()}") }.startsWith("PING")

    private fun waitFor(what: String, done: () -> Boolean) {
        val end = System.nanoTime() + 30_000_000_000
        while (!done()) {
            check(System.nanoTime() < end) { "$what: never. ${NamesService.now.value}" }
            Thread.sleep(100)
        }
    }

    @Test
    fun notesTheNamesAndRefusesTheBlockedOnes() {
        val screen = ActivityScenario.launch(MainActivity::class.java)
        assertTrue("the network works before", finds("example.com"))
        assertNull("allowed by the script", VpnService.prepare(context))
        NamesService.turnOn(context)
        waitFor("running") { NamesService.now.value.running }
        Thread.sleep(2_000)
        assertTrue("names are still found", finds("www.example.com"))
        waitFor("noted") { book.asked.values.any { it.name == "www.example.com" } }
        say("${book.asked.values}")

        NamesService.block(context, "example.org", true)
        assertFalse("a blocked name is not found", finds("www.example.org"))
        waitFor("refused") { book.asked.values.any { it.name == "www.example.org" && it.blocked > 0 } }
        assertTrue("others still are", finds("example.net"))
        NamesService.block(context, "example.org", false)
        val sent = Probes(context, null).detect().single { it.key == "net.vpn" }
        assertFalse("no name leaves the phone", "example" in sent.toString())

        val now = System.currentTimeMillis()
        val used = dataUsed(context, now - 24 * 3_600_000L, now)
        say("Data used: $used")
        assertNotNull(used)

        NamesService.turnOff(context)
        waitFor("off") { !NamesService.now.value.running }
        Thread.sleep(2_000)
        assertTrue("the network works after", finds("www.example.net"))
        assertFalse("nothing is noted any more", book.asked.values.any { it.name == "www.example.net" })
        assertFalse("no VPN is left", shell("ip addr").contains("10.111.222.1"))
        NamesService.turnOn(context)
        waitFor("running again") { NamesService.now.value.running }
        Thread.sleep(2_000)
        assertTrue("names are found again", finds("example.com"))
        waitFor("noted again") { book.asked.values.any { it.name == "example.com" } }
        NamesService.turnOff(context)
        waitFor("off again") { !NamesService.now.value.running }
        assertTrue("the list is kept", NamesState(context).read().asked.isNotEmpty())
        NamesService.forget(context)
        screen.close()
    }
}
