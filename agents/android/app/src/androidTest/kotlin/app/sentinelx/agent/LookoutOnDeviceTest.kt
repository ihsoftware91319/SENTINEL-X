package app.sentinelx.agent

import android.app.NotificationManager
import android.content.Context
import android.os.Bundle
import android.os.SystemClock
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The lookout on real Android: whether a service without a screen may hear the Wi-Fi, count who is on it and warn. The emulated phone
 * has one Wi-Fi without a password and no Bluetooth, so tags are not covered.
 */
@RunWith(AndroidJUnit4::class)
class LookoutOnDeviceTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()
    private val state = LookoutState(context)

    private fun say(text: String) = InstrumentationRegistry.getInstrumentation().sendStatus(0, Bundle().apply { putString("lookout", text) })

    private fun waitFor(what: String, true_: () -> Boolean) {
        val end = SystemClock.elapsedRealtime() + 90_000
        while (!true_()) {
            check(SystemClock.elapsedRealtime() < end) { "$what: never. Last: ${state.last} ${LookoutService.now.value}" }
            Thread.sleep(250)
        }
    }

    @Test
    fun watchesWithTheAppClosed() = runBlocking {
        val screen = ActivityScenario.launch(MainActivity::class.java)
        val scanner = Scanner(context)
        waitFor("on the Wi-Fi") { scanner.net() != null }
        val net = scanner.net()!!
        scanner.remember(net, true)
        LookoutService.turnOn(context)
        waitFor("the first look") { state.last != null && !LookoutService.now.value.looking }
        say("First look: ${state.last} ${state.memory}")
        assertEquals(net.name, state.memory.joined?.name)
        val home = state.memory.home(net.name)!!
        assertTrue("the router is counted", home.devices.isNotEmpty() && home.doors[net.id] != null)

        // Everything again without a screen, as on a phone in a pocket.
        screen.moveToState(Lifecycle.State.CREATED)
        InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommand("input keyevent KEYCODE_HOME").close()
        delay(8_000)
        // As if the first day were over and the router had never been met.
        state.change { m -> m.copy(homes = listOf(home.copy(since = home.since - 2 * Memory.DAY_MS, doors = mapOf(net.id to "a4:11:22:33:44:55"), devices = emptyList()))) to emptyList() }
        val before = state.last!!.at
        LookoutService.look(context)
        waitFor("a look without a screen") { state.last!!.at > before && !LookoutService.now.value.looking }
        say("Without a screen: ${state.last} ${state.memory}")
        assertEquals("the name is still readable", net.name, state.memory.joined?.name)
        assertTrue("Android ran its searches", state.last!!.missing.none { "failed" in it || "could not be counted" in it || "permission" in it })
        val rules = History.of(context).events().map { it.rule }
        say("Found: $rules")
        assertTrue("$rules", "wifi.router_changed" in rules)
        val notes = context.getSystemService(NotificationManager::class.java).activeNotifications.map { it.id }
        assertTrue("$notes", 3 in notes && 1 in notes)

        // The drill, on what this phone really knows. It must not change any of it.
        val (memory, events) = state.memory to History.of(context).events()
        val report = Drill(context).run()
        say("Drill: ${report.summary} ${report.warnings} ${report.results.filter { it.outcome != Outcome.CAUGHT }}")
        val outcome = report.results.associate { it.id to it.outcome }
        listOf("spy_app", "screen_app", "certificate", "wifi_stranger", "wifi_router", "wifi_open_copy").forEach { assertEquals(it, Outcome.CAUGHT, outcome[it]) }
        listOf("store_app", "wifi_closed_copy", "tag").forEach { assertEquals(it, Outcome.MISSED, outcome[it]) }
        assertEquals("the phone has no Bluetooth", Fix.BLUETOOTH, report.results.single { it.id == "tag" }.fix)
        assertTrue("its notification arrived", report.warnings.none { "did not show" in it })
        assertEquals("the lookout keeps what it knew", memory, state.memory)
        assertEquals("nothing was recorded", events, History.of(context).events())

        LookoutService.turnOff(context)
        scanner.remember(net, false)
        screen.close()
    }
}
