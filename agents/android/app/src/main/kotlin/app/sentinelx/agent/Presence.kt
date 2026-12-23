package app.sentinelx.agent

import org.json.JSONArray
import org.json.JSONObject

/** What was noticed about the phone. Times are clock times, 0 means never. Nothing older is kept. */
data class Signals(
    /** Without a screen lock an unlock says little, because anybody can do it. */
    val lockSet: Boolean = true,
    val unlockedAt: Long = 0,
    /** The phone's own motion detector noticed that it is being carried. */
    val movedAt: Long = 0,
    /** It started to move after a long rest, and was not unlocked since. */
    val takenAt: Long = 0,
    /** How often the screen was woken since then without being unlocked. */
    val wakes: Int = 0,
    val unpluggedAt: Long = 0,
    val simChangedAt: Long = 0,
    /** The Bluetooth device the owner chose. Null while it is not known whether it is connected. */
    val nearby: Boolean? = null,
    val nearbyLostAt: Long = 0,
    /** When the enrolled laptop last answered. It is reachable at home only. */
    val laptopAt: Long = 0,
) {
    fun unlocked(now: Long) = copy(unlockedAt = now, takenAt = 0, wakes = 0, unpluggedAt = 0, simChangedAt = 0, nearbyLostAt = 0)

    fun carried(now: Long, locked: Boolean): Signals {
        val rested = now - maxOf(movedAt, unlockedAt) >= REST
        return copy(movedAt = now, takenAt = if (locked && rested && takenAt == 0L) now else takenAt)
    }

    fun woken(locked: Boolean) = if (locked && takenAt > 0) copy(wakes = wakes + 1) else this

    fun unplugged(now: Long, locked: Boolean) = if (locked) copy(unpluggedAt = now) else this

    fun near(connected: Boolean, now: Long) = copy(nearby = connected, nearbyLostAt = if (connected) 0 else now)

    fun toJson(): JSONObject = JSONObject()
        .put("lockSet", lockSet).put("unlockedAt", unlockedAt).put("movedAt", movedAt).put("takenAt", takenAt).put("wakes", wakes)
        .put("unpluggedAt", unpluggedAt).put("simChangedAt", simChangedAt).put("nearby", nearby ?: JSONObject.NULL)
        .put("nearbyLostAt", nearbyLostAt).put("laptopAt", laptopAt)

    companion object {
        /** Lying still for this long, so that being carried is something new. */
        const val REST = 30 * 60_000L

        fun of(json: JSONObject) = Signals(
            json.optBoolean("lockSet", true), json.optLong("unlockedAt"), json.optLong("movedAt"), json.optLong("takenAt"), json.optInt("wakes"),
            json.optLong("unpluggedAt"), json.optLong("simChangedAt"), if (json.isNull("nearby")) null else json.optBoolean("nearby"),
            json.optLong("nearbyLostAt"), json.optLong("laptopAt"),
        )
    }
}

/** The states of the master plan. None of them says who holds the phone. */
enum class Holder(val key: String, val text: String) {
    LIKELY("owner_likely_present", "You probably have it"),
    UNCERTAIN("owner_presence_uncertain", "Not clear who has it"),
    HANDOFF("device_handoff_suspected", "Somebody else may have it"),
    UNUSUAL("unusual_movement", "Moved in an unusual way"),
    WEARABLE_LOST("trusted_wearable_disconnected", "Your Bluetooth device is out of reach"),
}

data class Reason(val text: String, val points: Int)

data class Estimate(val holder: Holder, val confidence: Int, val reasons: List<Reason>) {
    fun toJson(at: Long): JSONObject = JSONObject().put("state", holder.key).put("confidence", confidence).put("at", time(at))
        .put("reasons", JSONArray(reasons.map { JSONObject().put("text", it.text).put("points", it.points) }))
}

/**
 * How likely it is that the owner has the phone: a fixed sum with every part shown. The points are a
 * judgement by the makers of this app, not measured, and a sum never proves a person. So it stays
 * between 5 and 95, and nothing is locked, erased or reported because of it.
 */
fun estimate(s: Signals, now: Long): Estimate {
    fun age(at: Long) = (now - at).coerceAtLeast(0)
    val reasons = buildList {
        add(Reason("Starting point, without any sign", START))
        val unlocked = age(s.unlockedAt)
        when {
            s.unlockedAt == 0L -> add(Reason("No unlocking seen yet", 0))
            !s.lockSet -> add(Reason("Opened ${span(unlocked)} ago, but no screen lock is set, so anybody could", if (unlocked < HOUR) 10 else 0))
            unlocked < 10 * MINUTE -> add(Reason("Unlocked ${span(unlocked)} ago", 40))
            unlocked < HOUR -> add(Reason("Unlocked ${span(unlocked)} ago", 30))
            unlocked < 4 * HOUR -> add(Reason("Unlocked ${span(unlocked)} ago", 15))
            else -> add(Reason("Last unlocked ${span(unlocked)} ago", 0))
        }
        if (s.nearby == true) add(Reason("Your Bluetooth device is connected", 25))
        // It also happens with an empty battery or a wall in between, so it counts little.
        if (s.nearby == false && s.nearbyLostAt > 0) add(Reason("Your Bluetooth device disconnected ${span(age(s.nearbyLostAt))} ago. That alone means little", -10))
        if (s.laptopAt > 0 && age(s.laptopAt) < 20 * MINUTE) add(Reason("Your laptop answered ${span(age(s.laptopAt))} ago, so it is at home", 10))
        if (s.taken(now)) add(Reason("Carried away after a long rest, and not unlocked for ${span(age(s.takenAt))}", -20))
        if (s.taken(now) && s.wakes >= WAKES) add(Reason("Its screen was woken ${s.wakes} times without unlocking it", -15))
        if (s.unpluggedAt > 0) add(Reason("Unplugged while locked, ${span(age(s.unpluggedAt))} ago", -10))
        if (s.simChangedAt > 0) add(Reason("The SIM changed ${span(age(s.simChangedAt))} ago, and it was not unlocked since", -25))
    }
    val confidence = reasons.sumOf { it.points }.coerceIn(5, 95)
    val holder = when {
        s.simChangedAt > 0 || s.taken(now) && s.wakes >= WAKES -> Holder.HANDOFF
        s.taken(now) && s.nearby != true -> Holder.UNUSUAL
        s.nearby == false && s.nearbyLostAt > 0 && age(s.nearbyLostAt) < HOUR -> Holder.WEARABLE_LOST
        confidence >= 60 -> Holder.LIKELY
        else -> Holder.UNCERTAIN
    }
    return Estimate(holder, confidence, reasons)
}

/** Most owners unlock within minutes after taking their phone. */
private fun Signals.taken(now: Long) = takenAt > 0 && now - takenAt >= 10 * MINUTE

private const val MINUTE = 60_000L
private const val HOUR = 60 * MINUTE
private const val START = 40
private const val WAKES = 3

fun span(ms: Long): String {
    fun of(n: Long, unit: String) = "$n $unit${if (n == 1L) "" else "s"}"
    return when {
        ms < MINUTE -> "less than a minute"
        ms < HOUR -> of(ms / MINUTE, "minute")
        ms < 48 * HOUR -> of(ms / HOUR, "hour")
        else -> of(ms / (24 * HOUR), "day")
    }
}

// --- SIM card --------------------------------------------------------------------------------

/** Which slots hold a card. Null means that Android does not say, for example in airplane mode. */
data class Sim(val slots: List<Boolean?>, val operator: String?) {
    /** What is not known now stays as it was. */
    fun after(old: Sim) = Sim(slots.mapIndexed { i, now -> now ?: old.slots.getOrNull(i) }, operator ?: old.operator)

    fun toJson(): JSONObject = JSONObject().put("slots", JSONArray(slots.map { it ?: JSONObject.NULL })).put("operator", operator ?: JSONObject.NULL)

    companion object {
        fun of(json: JSONObject) = Sim(
            json.getJSONArray("slots").let { a -> List(a.length()) { if (a.isNull(it)) null else a.getBoolean(it) } },
            if (json.isNull("operator")) null else json.getString("operator"),
        )
    }
}

/** What changed, in words. Null for no change. Another card of the same operator is not noticed. */
fun simChange(before: Sim, now: Sim): String? {
    val after = now.after(before)
    val pairs = before.slots.zip(after.slots)
    return when {
        pairs.any { (a, b) -> a == true && b == false } -> "A SIM card was taken out"
        pairs.any { (a, b) -> a == false && b == true } -> "A SIM card was put in"
        // With two cards the operator follows whichever is preferred, so it says nothing then.
        after.slots.count { it == true } == 1 && before.operator != null && after.operator != before.operator -> "The SIM card is from another operator"
        else -> null
    }
}

// --- Findings --------------------------------------------------------------------------------

fun movedFinding(started: Long, cause: Cause, alarms: Int) = Finding(
    "theft.moved", Level.SUSPICIOUS, true, "The guarded phone was moved",
    "While the guard was on, ${cause.text}. Nobody unlocked it within 10 seconds, so the alarm went off. This does not say who it was.",
    "If it was you, choose \"I know this\". If the phone is gone, block the SIM through your operator and change the passwords of accounts on it.",
    listOf("Guard on since" to time(started), "Noticed" to cause.text, "Alarms" to alarms.toString()), listOf(started.toString()),
)

fun restartFinding(started: Long, seen: Long) = Finding(
    "theft.restarted", Level.UNUSUAL, false, "The phone was off or restarted while guarded",
    "Switching a phone off ends the guard. An empty battery and an update do the same.",
    "If you did not do this, look at who was near the phone at that time.",
    listOf("Guard on since" to time(started), "Last seen guarding" to time(seen)), listOf(started.toString()),
)

fun simFinding(what: String, at: Long) = Finding(
    "theft.sim_changed", Level.SUSPICIOUS, false, what,
    "Thieves often remove the card first, so that the phone cannot be called or found. Android does not tell apps which card it is.",
    "If you did this yourself, choose \"I know this\". If not, ask your operator to block the card.", emptyList(), listOf(time(at)),
)
