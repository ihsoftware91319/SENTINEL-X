package app.sentinelx.agent

import kotlin.math.sqrt

/** One value of the accelerometer in m/s². At rest it shows which way is down. */
data class Force(val x: Float, val y: Float, val z: Float) {
    fun distance(other: Force): Float {
        val (dx, dy, dz) = Force(x - other.x, y - other.y, z - other.z)
        return sqrt(dx * dx + dy * dy + dz * dz)
    }
}

/**
 * Says when a phone that lay still was picked up. No Android calls, so it can be tested with made-up movements.
 *
 * It compares which way is down with how the phone lay. A knock on the table or its own vibration is short
 * or goes back and forth, so the middle of the last few readings hardly changes.
 */
class Stillness(private val calm: Long = 10_000) {
    private val last = ArrayDeque<Force>()
    private var anchor: Force? = null
    private var anchorAt = 0L
    private var readAt: Long? = null
    private var turned = 0
    private var coveredAtRest: Boolean? = null
    private var uncoveredAt: Long? = null

    /** How the phone lay when it came to rest. Null until then. */
    var rest: Force? = null
        private set

    fun reset() {
        last.clear()
        anchor = null
        readAt = null
        turned = 0
        rest = null
        coveredAtRest = null
        uncoveredAt = null
    }

    /**
     * @param covered whether something is close in front of the screen, null without such a sensor.
     * @return what moved, or null.
     */
    fun read(at: Long, force: Force, covered: Boolean?): Cause? {
        // Some phones deliver many more readings than asked for.
        if (readAt?.let { at - it < STEP } == true) return null
        readAt = at
        last.addLast(force)
        if (last.size > 5) last.removeFirst()
        if (last.size < 5) return null
        val now = Force(middle { it.x }, middle { it.y }, middle { it.z })
        val lying = rest
        if (lying == null) {
            if (anchor?.let { now.distance(it) > QUIET } != false) {
                anchor = now
                anchorAt = at
            } else if (at - anchorAt >= calm) {
                rest = now
                coveredAtRest = covered
            }
            return null
        }
        turned = if (now.distance(lying) > MOVED) turned + 1 else 0
        uncoveredAt = if (coveredAtRest == true && covered == false) uncoveredAt ?: at else null
        return when {
            turned >= 3 -> Cause.MOVED
            uncoveredAt?.let { at - it >= 1_000 } == true -> Cause.UNCOVERED
            else -> null
        }
    }

    /** Without the highest and the lowest value, so that one knock does not count. */
    private fun middle(of: (Force) -> Float) = last.map(of).sorted().subList(1, 4).average().toFloat()

    private companion object {
        const val STEP = 150L
        const val QUIET = 0.6f

        /** About nine degrees. */
        const val MOVED = 1.5f
    }
}

enum class Cause(val text: String) {
    MOVED("it was picked up or turned"),
    UNCOVERED("it was taken out of a pocket or bag, or turned over"),
    UNPLUGGED("its charger was pulled out"),
}

enum class Phase { OFF, WAITING, GUARDING, WARNING, ALARM }

/**
 * Guarding one phone, step by step. It decides nothing but when to warn and when to sound the alarm.
 * Only unlocking ends it, because Android then has checked the fingerprint or the PIN.
 */
class GuardSteps(private val grace: Long = 10_000, private val sounds: Long = 120_000, calm: Long = 10_000) {
    private val still = Stillness(calm)
    private var since = 0L
    private var heardAt = 0L

    var phase = Phase.OFF
        private set
    var cause: Cause? = null
        private set
    var alarms = 0
        private set

    /** The accelerometer has been silent for so long that nothing is being noticed. */
    var blind = false
        private set

    fun start(at: Long) {
        still.reset()
        phase = Phase.WAITING
        cause = null
        alarms = 0
        blind = false
        heardAt = at
        since = at
    }

    fun stop() {
        phase = Phase.OFF
    }

    fun moved(at: Long, force: Force, covered: Boolean?, locked: Boolean) {
        if (phase == Phase.OFF) return
        heardAt = at
        blind = false
        val found = still.read(at, force, covered)
        when (phase) {
            // An unlocked phone is in use, so it does not count as put down.
            Phase.WAITING -> if (!locked) still.reset() else if (still.rest != null) enter(Phase.GUARDING, at)
            Phase.GUARDING -> if (found != null) warn(found, at)
            else -> {}
        }
    }

    fun unplugged(at: Long) {
        if (phase == Phase.GUARDING) warn(Cause.UNPLUGGED, at)
    }

    /** @return true when the owner unlocked the phone, which ends the guard. */
    fun tick(at: Long, locked: Boolean, inCall: Boolean): Boolean {
        if (phase == Phase.OFF) return false
        blind = at - heardAt >= SILENCE
        if (!locked && phase != Phase.WAITING) {
            stop()
            return true
        }
        when (phase) {
            // Nobody wants an alarm in the ear. It comes when the call is over.
            Phase.WARNING -> if (at - since >= grace && !inCall) {
                alarms++
                enter(Phase.ALARM, at)
            }
            Phase.ALARM -> if (at - since >= sounds) {
                still.reset()
                enter(Phase.WAITING, at)
            }
            else -> {}
        }
        return false
    }

    private fun warn(found: Cause, at: Long) {
        cause = found
        enter(Phase.WARNING, at)
    }

    private fun enter(next: Phase, at: Long) {
        phase = next
        since = at
    }

    companion object {
        const val SILENCE = 30_000L
    }
}
