package app.sentinelx.agent

import android.app.Application
import android.app.NotificationManager
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

/** What the drill concludes, with made-up phones. Robolectric only for its JSON. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [29])
class DrillTest {
    private val now = 1_800_000_000_000L
    private fun run(eyes: Eyes) = drill(eyes, now).associateBy { it.id }
    private fun Map<String, Imitation>.ids(outcome: Outcome) = values.filter { it.outcome == outcome }.map { it.id }

    @Test
    fun onAPhoneWithEverythingOnTheKnownGapsStay() {
        val found = run(eyes(now))
        assertEquals(listOf("store_app", "wifi_copied_address", "wifi_closed_copy", "tag_changing", "guard_level", "sim_same"), found.ids(Outcome.MISSED))
        assertEquals(listOf("link", "pin", "spy", "hole"), found.ids(Outcome.UNTRIED))
        assertTrue("a known gap is not blamed on a switch", found.ids(Outcome.MISSED).all { found.getValue(it).fix == null })
        assertEquals(15, found.ids(Outcome.CAUGHT).size)
        fun said(id: String, text: String) = assertTrue("$id: ${found.getValue(id).detail}", text in found.getValue(id).detail)
        said("spy_app", "has no icon but may use sensitive data")
        said("screen_app", "may read and control the screen")
        said("fake_system", "calls itself \"Google Play Services\"")
        said("replaced_app", "was replaced by an app from another maker")
        said("certificate", "A certificate was added")
        said("plain_app", "only listed under Safety, without a notification")
        said("wifi_stranger", "New on your Wi-Fi")
        assertFalse("this one is announced", "only listed" in found.getValue("wifi_stranger").detail)
        said("wifi_router", "Another device answers as the router of \"Maple\"")
        said("wifi_open_copy", "This Wi-Fi may be a copy")
        said("wifi_weak", "outdated protection")
        said("tag", "A tracking tag seems to move with you: AirTag")
        said("guard_taken", "The guarded phone was moved")
        said("sim_out", "A SIM card was taken out")
    }

    @Test
    fun whileTheLookoutLearnsAStrangerGetsPast() {
        val all = eyes(now)
        val young = all.memory.homes.single().copy(since = now - Memory.DAY_MS / 2)
        val found = run(all.copy(memory = all.memory.copy(homes = listOf(young))))
        assertEquals(Outcome.MISSED, found.getValue("wifi_stranger").outcome)
        assertEquals(Fix.WAIT, found.getValue("wifi_stranger").fix)
        assertTrue(moment(young.learnedAt) in found.getValue("wifi_stranger").detail)
        assertEquals("another router is noticed from the first look on", Outcome.CAUGHT, found.getValue("wifi_router").outcome)
    }

    @Test
    fun whatIsSwitchedOffIsAMissAndSaysWhere() {
        val off = Blind("off", Fix.AROUND)
        val found = run(eyes(now).copy(lookout = off, watch = Blind("off", Fix.GUARD), tags = Blind("no Bluetooth", Fix.BLUETOOTH)))
        assertEquals(listOf("wifi_stranger", "wifi_router", "wifi_open_copy", "wifi_weak", "tag"), found.values.filter { it.fix == Fix.AROUND }.map { it.id })
        assertEquals(listOf("guard_taken", "guard_unplugged", "guard_turned", "sim_out"), found.values.filter { it.fix == Fix.GUARD }.map { it.id })
        // No switch closes a known gap, so none is named.
        assertEquals(run(eyes(now)).ids(Outcome.MISSED), found.values.filter { it.outcome == Outcome.MISSED && it.fix == null }.map { it.id })
        val tags = run(eyes(now).copy(tags = Blind("no Bluetooth", Fix.BLUETOOTH)))
        assertEquals(listOf("tag"), tags.values.filter { it.fix == Fix.BLUETOOTH }.map { it.id })
        val unknown = run(eyes(now).copy(memory = Memory()))
        assertEquals(Fix.AROUND, unknown.getValue("wifi_stranger").fix)
        assertEquals("needs no home", Outcome.CAUGHT, unknown.getValue("wifi_open_copy").outcome)
    }

    @Test
    fun whatCannotBeReadIsNotCalledSafe() {
        val all = eyes(now)
        val found = run(all.copy(phone = all.phone.copy(apps = null, certificates = null), sim = Sim(listOf(false, null), null)))
        assertTrue(found.values.filter { it.id in setOf("spy_app", "screen_app", "fake_system", "replaced_app", "certificate", "plain_app") }.all { it.outcome == Outcome.MISSED && "could not be read" in it.detail })
        assertEquals(Outcome.UNTRIED, found.getValue("sim_out").outcome)
    }

    @Test
    fun aReportSurvivesBeingWrittenDown() {
        val report = DrillReport(now, drill(eyes(now).copy(lookout = Blind("off", Fix.AROUND)), now), listOf("one"))
        assertEquals(report, DrillReport.of(JSONObject(report.toJson().toString())))
        assertEquals("10 of 21 imitated attacks noticed, 11 missed.", report.summary)
    }

    companion object {
        /** A phone with everything on, and a home that the lookout knows for nine days. */
        fun eyes(now: Long): Eyes {
            val old = now - 9 * Memory.DAY_MS
            fun device(n: Int) = Known("a4:11:22:33:44:%02x".format(n), "192.168.1.$n", "", Kind.OTHER, old, now)
            val home = HomeBook("Maple", old, mapOf("02:00:00:00:00:01" to "a4:11:22:33:44:01"), listOf(device(1), device(20), device(21)))
            val torch = InstalledApp("com.example.torch", "Torch", "1", Origin.OUTSIDE, null, false, listOf("SMS"), emptySet(), setOf("t"), setOf("t"))
            return Eyes(
                Snapshot(listOf(torch), 200, true, false, "2022-04-05", emptyList(), emptyList()),
                Memory(listOf(home), joined = Joined("Maple", Lock.GOOD)), Sim(listOf(true, false), "Operator"),
            )
        }
    }
}

/** The same on simulated Android, where nothing is turned on. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28, 29, 34])
class DrillOnAndroidTest {
    private val app = ApplicationProvider.getApplicationContext<Application>()

    @Test
    fun leavesEverythingAsItWas() = runBlocking(Dispatchers.IO) {
        val lookout = LookoutState(app)
        val memory = DrillTest.eyes(System.currentTimeMillis()).memory
        lookout.on = true
        lookout.change { memory to emptyList() }
        val notes = shadowOf(app.getSystemService(NotificationManager::class.java))
        val asks = android.os.Build.VERSION.SDK_INT >= 33
        if (asks) shadowOf(app).grantPermissions(android.Manifest.permission.POST_NOTIFICATIONS)
        assertEquals(Status.NOT_TESTED, Probes(app, null).detect().single { it.key == "agent.drill" }.status)

        val steps = mutableListOf<Int>()
        val report = Drill(app).run { _, total -> steps += total }
        assertEquals(List(21) { 21 }, steps)
        assertEquals(memory, lookout.memory)
        assertNull(lookout.last)
        assertTrue("no made-up finding is recorded", History.of(app).events().isEmpty())
        assertNull(WatchState(app).guard)
        assertEquals("only its own notification", listOf("The attack drill is over"), notes.allNotifications.map { shadowOf(it).contentTitle })
        assertTrue(report.summary in shadowOf(notes.allNotifications.single()).contentText)
        assertEquals(report, DrillState(app).last)
        val sent = Probes(app, null).detect().single { it.key == "agent.drill" }
        assertEquals(Status.AVAILABLE, sent.status)
        assertEquals(25, sent.data.getJSONArray("results").length())
    }

    @Test
    fun saysWhenWarningsWouldNotArrive() {
        shadowOf(app.getSystemService(NotificationManager::class.java)).setNotificationsEnabled(false)
        assertTrue("did not show the notification" in Drill(app).run().warnings.first())
    }
}
