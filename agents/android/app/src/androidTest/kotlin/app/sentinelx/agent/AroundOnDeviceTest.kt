package app.sentinelx.agent

import android.content.Context
import android.os.Bundle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/** The look around with Android's own Wi-Fi and network. The emulated phone has a Wi-Fi of its own, and no Bluetooth. */
@RunWith(AndroidJUnit4::class)
class AroundOnDeviceTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val scanner = Scanner(context)
    private val found = ConcurrentHashMap<String, Thing>()
    private fun show(things: List<Thing>) = things.forEach { found[it.id] = it }

    private fun say(text: String) = InstrumentationRegistry.getInstrumentation().sendStatus(0, Bundle().apply { putString("around", text) })

    @Test
    fun hearsTheWifiAndFindsTheRouterOnlyAfterAYes() = runBlocking {
        // Android lets only an app on the screen search and know what is near. Opening it starts a look around of its own.
        ActivityScenario.launch(MainActivity::class.java)
        repeat(30) { if (scanner.net() == null) delay(1_000) }
        delay(3_000)
        val senses = scanner.senses()
        say("$senses")
        assertTrue("allowed, with location and Wi-Fi on", senses.allowed && senses.location && senses.wifi)
        say("Wi-Fi: ${scanner.wifi(::show)} ${found.values}")
        assertTrue("a network was heard", found.values.any { it.kind == Kind.NETWORK && it.named })
        say("Bluetooth: ${scanner.bluetooth(::show)}")

        val net = scanner.net()!!
        assertEquals(false, net.mine)
        found.clear()
        say("Before the yes: ${scanner.home(::show)}")
        assertTrue("nothing was asked", found.isEmpty())
        scanner.remember(net, true)
        assertTrue(scanner.net()!!.mine)
        val from = System.nanoTime()
        say("After the yes: ${scanner.home(::show)} ${found.values}, ${(System.nanoTime() - from) / 1_000_000} ms")
        assertTrue("the router answered", found.values.any { it.kind == Kind.ROUTER })
        scanner.remember(net, false)
    }
}
