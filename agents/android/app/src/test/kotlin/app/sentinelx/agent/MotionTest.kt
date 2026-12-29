package app.sentinelx.agent

import kotlin.math.cos
import kotlin.math.sin
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private const val G = 9.81f
private val FLAT = Force(0f, 0f, G)

private fun tilted(degrees: Double) = Math.toRadians(degrees).let { Force(0f, (G * sin(it)).toFloat(), (G * cos(it)).toFloat()) }

/** Made-up movements, five readings a second. They prove the logic, not how a real sensor behaves. */
class MotionTest {
    private val steps = GuardSteps()
    private var now = 0L
    private var locked = true
    private var covered: Boolean? = null
    private var inCall = false

    private fun feel(ms: Long, force: (Int) -> Force = { FLAT }) {
        repeat((ms / 200).toInt()) { i ->
            now += 200
            steps.moved(now, force(i), covered, locked)
            if (now % 1_000 == 0L) steps.tick(now, locked, inCall)
        }
    }

    private fun guarded() {
        steps.start(now)
        feel(13_000)
        assertEquals(Phase.GUARDING, steps.phase)
    }

    @Test
    fun pickedUpWarnsThenAlarmsThenGuardsAgain() {
        guarded()
        feel(1_600) { tilted(30.0) }
        assertEquals(Phase.WARNING, steps.phase)
        assertEquals(Cause.MOVED, steps.cause)
        feel(9_000) { tilted(30.0) }
        assertEquals("ten seconds to unlock", Phase.WARNING, steps.phase)
        feel(3_000)
        assertEquals("putting it back does not help", Phase.ALARM, steps.phase)
        assertEquals(1, steps.alarms)
        feel(121_000)
        assertEquals(Phase.WAITING, steps.phase)
        feel(13_000)
        assertEquals(Phase.GUARDING, steps.phase)
    }

    @Test
    fun unlockingEndsItAtEveryStep() {
        for (after in listOf(0L, 2_000L, 15_000L)) {
            locked = true
            guarded()
            feel(after) { tilted(40.0) }
            locked = false
            assertTrue(steps.tick(now, locked, false))
            assertEquals(Phase.OFF, steps.phase)
        }
    }

    @Test
    fun knocksAndVibrationAreNotMovement() {
        guarded()
        feel(30_000) { if (it % 10 == 0) Force(3f, 2f, 14f) else FLAT }
        assertEquals(Phase.GUARDING, steps.phase)
        // A ringing phone on a table.
        feel(30_000) { Force(if (it % 2 == 0) 1.2f else -1.2f, 0f, G + if (it % 3 == 0) 1.2f else -1.2f) }
        assertEquals(Phase.GUARDING, steps.phase)
        feel(5_000) { tilted(5.0) }
        assertEquals(Phase.GUARDING, steps.phase)
    }

    @Test
    fun waitsForTheLockAndForRest() {
        steps.start(now)
        locked = false
        feel(20_000)
        assertEquals("still in use", Phase.WAITING, steps.phase)
        assertFalse(steps.tick(now, locked, false))
        locked = true
        feel(20_000) { tilted(if (it % 20 < 10) 0.0 else 50.0) }
        assertEquals("being carried", Phase.WAITING, steps.phase)
        feel(13_000)
        assertEquals(Phase.GUARDING, steps.phase)
    }

    @Test
    fun takenOutOfAPocket() {
        covered = true
        guarded()
        covered = false
        feel(2_000)
        assertEquals(Cause.UNCOVERED, steps.cause)
        // Something that comes closer is not a theft.
        locked = false
        steps.tick(now, locked, false)
        locked = true
        guarded()
        covered = true
        feel(5_000)
        assertEquals(Phase.GUARDING, steps.phase)
    }

    @Test
    fun unpluggedAndDuringACall() {
        steps.unplugged(now)
        assertEquals(Phase.OFF, steps.phase)
        guarded()
        inCall = true
        steps.unplugged(now)
        feel(30_000)
        assertEquals("no alarm in the ear", Phase.WARNING, steps.phase)
        inCall = false
        feel(1_000)
        assertEquals(Phase.ALARM, steps.phase)
    }

    @Test
    fun aSilentSensorIsAdmitted() {
        guarded()
        now += GuardSteps.SILENCE
        steps.tick(now, locked, false)
        assertTrue(steps.blind)
        feel(1_000)
        assertFalse(steps.blind)
    }

    @Test
    fun moreReadingsThanAskedForChangeNothing() {
        steps.start(now)
        // 200 a second. One second of shaking must still be needed, not five readings.
        repeat(13 * 200) { now += 5; steps.moved(now, FLAT, null, true) }
        assertEquals(Phase.GUARDING, steps.phase)
        repeat(20) { now += 5; steps.moved(now, tilted(60.0), null, true) }
        assertEquals(Phase.GUARDING, steps.phase)
    }

    /** Lying flat the whole time, so gravity tells nothing. */
    private fun spin(ms: Long, rate: (Int) -> Float) = repeat((ms / 200).toInt()) { i ->
        feel(200)
        steps.spun(now, Force(0f, 0f, rate(i)))
    }

    @Test
    fun turningOnTheTableIsNoticedByTheGyroscope() {
        guarded()
        spin(20_000) { 0.01f } // The small error that every such sensor has.
        spin(10_000) { if (it % 2 == 0) 2f else -2f } // Its own vibration.
        assertEquals(Phase.GUARDING, steps.phase)
        spin(1_600) { 0.6f }
        assertEquals(Phase.WARNING, steps.phase)
        assertEquals(Cause.TURNED, steps.cause)
    }

    private fun north(degrees: Double, strength: Double = 20.0) = Math.toRadians(degrees).let { Force((strength * sin(it)).toFloat(), (strength * cos(it)).toFloat(), -40f) }

    private fun compass(ms: Long, field: (Int) -> Force) = repeat((ms / 200).toInt()) { i ->
        feel(200)
        steps.points(now, field(i))
    }

    @Test
    fun withoutAGyroscopeTheCompassNoticesTurningButNotMetal() {
        guarded()
        compass(5_000) { north((it % 5).toDouble()) }
        compass(5_000) { north(80.0, 45.0) } // A speaker is put down next to it.
        compass(600) { north(60.0) } // Too short to be more than a disturbance.
        compass(2_000) { north(0.0) }
        assertEquals(Phase.GUARDING, steps.phase)
        compass(1_600) { north(60.0) }
        assertEquals(Phase.WARNING, steps.phase)
    }

    @Test
    fun aCompassThatHardlyMeasuresAnythingIsIgnored() {
        guarded()
        compass(20_000) { north(it * 40.0, 3.0) }
        assertEquals(Phase.GUARDING, steps.phase)
    }
}
