package app.sentinelx.agent

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

fun memoryHistory() = History(
    Room.inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), Store::class.java).allowMainThreadQueries().build(),
)

private const val MINUTE = 60_000L
private const val DAY = 24 * 60 * MINUTE

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28, 34])
class HistoryTest {
    private val history = memoryHistory()
    private var phone = PHONE
    private var now = 1_766_500_000_000L
    private val alerts = mutableListOf<List<String>>()
    private var allowed = true
    private val guard = Guard(history, { phone }, { events -> alerts.add(events.map { it.title }); allowed }, { now })

    private fun check(after: Long = 15 * MINUTE) {
        now += after
        guard.check()
    }

    private val unlocked get() = PHONE.copy(screenLock = false)
    private fun event() = history.events().single()
    private fun answer(vararg verdicts: Verdict) {
        history.confirmed(history.waiting(99))
        history.judged(now, verdicts.toList())
    }

    @Test
    fun theFirstCheckSetsAStartingPoint() {
        phone = PHONE.copy(apps = listOf(APP))
        check()
        assertEquals(emptyList<Event>(), history.events())
        phone = PHONE.copy(apps = listOf(APP, APP.copy(id = "com.example.second")))
        repeat(3) { check() }
        assertEquals("app.new_outside", event().rule)
        phone = PHONE.copy(apps = listOf(APP.copy(signers = setOf("bb"), lineage = setOf("bb"))))
        repeat(3) { check() }
        assertEquals(setOf("app.new_outside", "app.signer_changed"), history.events().map { it.rule }.toSet())
    }

    @Test
    fun aFailedFirstReadIsNotAStartingPoint() {
        phone = PHONE.copy(apps = null, missing = listOf("installed apps: failed"))
        check()
        phone = PHONE.copy(apps = listOf(APP))
        check()
        assertEquals(emptyList<Event>(), history.events())
        assertEquals(emptyList<String>(), history.checked()!!.missing)
    }

    @Test
    fun oneAlertForOneThing() {
        phone = unlocked
        repeat(3) { check() }
        assertEquals(1, alerts.size)
        assertEquals(1, history.events().size)
        assertTrue(event().lastAt > event().firstAt)
    }

    @Test
    fun aBlockedAlertIsTriedAgainAndUnusualThingsStaySilent() {
        phone = PHONE.copy(usbDebugging = true)
        check()
        assertEquals(0, alerts.size)
        allowed = false
        phone = unlocked
        repeat(2) { check() }
        allowed = true
        repeat(2) { check() }
        assertEquals(3, alerts.size)
    }

    @Test
    fun knownStaysQuietOnThePhoneOnly() {
        phone = unlocked
        check()
        history.mark(event(), true)
        check()
        assertFalse(event().open)
        assertEquals(1, history.waitingCount())
        answer()
        assertFalse("the dashboard's silence does not undo it", event().open)
        history.mark(event(), false)
        assertTrue(event().open)
    }

    @Test
    fun verdictsFromTheDashboard() {
        phone = unlocked
        check()
        val print = event().fingerprint
        answer(Verdict(print, "expected", now))
        check()
        assertEquals("expected", event().state)
        // Dealt with, but still there: open again, with a new alert.
        now += MINUTE
        answer(Verdict(print, "resolved", now))
        assertFalse(event().open)
        check()
        assertTrue(event().open)
        assertEquals(2, alerts.size)
        // An older answer that arrives late changes nothing.
        history.confirmed(history.waiting(9))
        history.judged(now - DAY, listOf(Verdict(print, "expected", now)))
        assertTrue(event().open)
    }

    @Test
    fun aChangeDuringSendingKeepsWaiting() {
        phone = unlocked
        check()
        val sent = history.waiting(9)
        check()
        history.confirmed(sent)
        assertEquals(1, history.waitingCount())
    }

    @Test
    fun anotherBackendGetsEverythingAgain() {
        phone = unlocked
        check()
        history.belongsTo("first")
        answer(Verdict(event().fingerprint, "expected", now))
        history.belongsTo("first")
        assertEquals(0, history.waitingCount())
        history.belongsTo("second")
        assertEquals(1, history.waitingCount())
    }

    @Test
    fun longGapsAreAdmittedAndOldEventsGo() {
        phone = unlocked
        check()
        assertNull(history.checked()!!.gap)
        val before = now
        phone = PHONE
        check(5 * 60 * MINUTE)
        check()
        assertEquals(before to before + 5 * 60 * MINUTE, history.checked()!!.gap)
        check(MINUTE)
        now += 8 * DAY - 10 * MINUTE
        check()
        assertNotNull("a new gap replaces the old one", history.checked()!!.gap)
        now += 91 * DAY
        check()
        assertEquals(emptyList<Event>(), history.events())
    }

    @Test
    fun aFloodCannotFillThePhone() {
        phone = PHONE.copy(apps = List(600) { APP.copy(id = "com.example.a$it", powers = setOf(Power.KEYBOARD)) })
        check()
        assertEquals(500, history.events().size)
    }
}
