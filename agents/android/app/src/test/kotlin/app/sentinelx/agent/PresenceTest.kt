package app.sentinelx.agent

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

private const val MIN = 60_000L

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class PresenceTest {
    private val start = 1_766_500_000_000L
    private val fresh = Signals().unlocked(start)
    private fun Signals.at(minutes: Long) = estimate(this, start + minutes * MIN)

    @Test
    fun unlockingFadesWithTime() {
        assertEquals(listOf(80, 70, 55, 40), listOf(5L, 30L, 120L, 600L).map { fresh.at(it).confidence })
        assertEquals(Holder.LIKELY, fresh.at(30).holder)
        assertEquals(Holder.UNCERTAIN, fresh.at(120).holder)
        assertEquals(Holder.UNCERTAIN, estimate(Signals(), start).holder)
    }

    @Test
    fun aSumNeverBecomesCertain() {
        val best = fresh.near(true, start).copy(laptopAt = start).at(1)
        assertEquals(95, best.confidence)
        val worst = Signals(takenAt = start, wakes = 9, unpluggedAt = start, simChangedAt = start, nearby = false, nearbyLostAt = start).at(20)
        assertEquals(5, worst.confidence)
        assertTrue("every part is shown", worst.reasons.size >= 6)
    }

    @Test
    fun withoutAScreenLockUnlockingProvesLittle() = assertEquals(50, fresh.copy(lockSet = false).at(1).confidence)

    @Test
    fun aLostWatchAloneIsNeverTheft() {
        val lost = fresh.near(true, start).near(false, start + 5 * MIN)
        assertEquals(Holder.WEARABLE_LOST, lost.at(6).holder)
        assertEquals(70, lost.at(6).confidence)
        assertEquals("after an hour it is only one sign", Holder.UNCERTAIN, lost.at(90).holder)
        assertEquals(Holder.LIKELY, lost.unlocked(start + 7 * MIN).at(8).holder)
    }

    @Test
    fun carriedAwayAfterARest() {
        // Walking around with a phone in the pocket is normal.
        val walking = (1L..60).fold(fresh) { s, m -> s.carried(start + m * MIN, true) }
        assertEquals(0L, walking.takenAt)
        val taken = fresh.carried(start + 40 * MIN, true)
        assertEquals("there is time to unlock it", Holder.LIKELY, taken.at(45).holder)
        assertEquals(Holder.UNUSUAL, taken.at(51).holder)
        assertEquals("your watch went with it", Holder.LIKELY, taken.near(true, start).at(65).holder)
        val woken = (1..3).fold(taken) { s, _ -> s.woken(true) }
        assertEquals(Holder.HANDOFF, woken.at(51).holder)
        assertEquals(Holder.LIKELY, woken.unlocked(start + 52 * MIN).at(53).holder)
        assertEquals("in use", 0L, fresh.carried(start + 40 * MIN, false).takenAt)
    }

    @Test
    fun aClockThatWasSetBackDoesNotBreakIt() = assertEquals(80, estimate(fresh, start - 600 * MIN).confidence)

    @Test
    fun survivesBeingStored() {
        val s = Signals(false, 1, 2, 3, 4, 5, 6, false, 7, 8)
        assertEquals(s, Signals.of(JSONObject(s.toJson().toString())))
        assertNull(Signals.of(JSONObject(Signals().toJson().toString())).nearby)
        val sim = Sim(listOf(true, null), null)
        assertEquals(sim, Sim.of(JSONObject(sim.toJson().toString())))
    }

    @Test
    fun simChanges() {
        val one = Sim(listOf(true, false), "41006")
        assertNull(simChange(one, one))
        assertNull("airplane mode", simChange(one, Sim(listOf(null, null), null)))
        assertEquals("A SIM card was taken out", simChange(one, Sim(listOf(false, false), null)))
        assertEquals("A SIM card was put in", simChange(one, Sim(listOf(true, true), null)))
        assertEquals("The SIM card is from another operator", simChange(one, Sim(listOf(true, false), "41001")))
        val two = Sim(listOf(true, true), "41006")
        assertNull("the preferred card changed", simChange(two, two.copy(operator = "41001")))
        assertEquals(Sim(listOf(true, false), "41006"), Sim(listOf(null, false), null).after(one))
    }
}
