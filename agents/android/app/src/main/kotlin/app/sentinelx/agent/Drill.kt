package app.sentinelx.agent

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.os.PowerManager
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneId
import org.json.JSONArray
import org.json.JSONObject

/*
 * The attack drill: harmless imitations of attacks, to see what this phone notices and what it misses. Only the owner starts it, here.
 *
 * It installs nothing, sends nothing and never sounds the alarm. It takes what the phone knows right now, adds a made-up attack to a
 * copy in memory, and gives that to the same rules as always. What they say is the result, whatever was expected. So a sense that is
 * switched off, or a lookout that is still learning, shows as a miss. The copy is thrown away: nothing here writes to the lookout, the
 * watch or the history.
 */

enum class Outcome { CAUGHT, MISSED, UNTRIED }

/** Why a miss need not stay one, and where the owner can change it. */
enum class Fix(val label: String?, val stop: Stop?) { WAIT(null, null), AROUND("Open Around", Stop.AROUND), GUARD("Open Guard", Stop.GUARD), BLUETOOTH("Bluetooth settings", null) }

data class Imitation(val id: String, val name: String, val outcome: Outcome, val detail: String, val fix: Fix? = null)

data class DrillReport(val at: Long, val results: List<Imitation>, val warnings: List<String>) {
    fun count(outcome: Outcome) = results.count { it.outcome == outcome }
    val tried get() = results.size - count(Outcome.UNTRIED)
    val summary get() = "${count(Outcome.CAUGHT)} of $tried imitated attacks noticed, ${count(Outcome.MISSED)} missed."

    /** The same form as on the computer. The dashboard reads both. */
    fun toJson(): JSONObject = JSONObject().put("at", time(at)).put("warnings", JSONArray(warnings)).put("left", JSONArray()).put(
        "results",
        JSONArray(results.map { JSONObject().put("id", it.id).put("name", it.name).put("outcome", it.outcome.name.lowercase()).put("detail", it.detail).put("fix", it.fix?.name) }),
    )

    companion object {
        fun of(json: JSONObject) = DrillReport(
            Instant.parse(json.getString("at")).toEpochMilli(),
            json.getJSONArray("results").let { rows ->
                List(rows.length()) { i ->
                    rows.getJSONObject(i).run {
                        Imitation(getString("id"), getString("name"), Outcome.valueOf(getString("outcome").uppercase()), getString("detail"), if (has("fix")) Fix.valueOf(getString("fix")) else null)
                    }
                }
            },
            json.getJSONArray("warnings").let { w -> List(w.length(), w::getString) },
        )
    }
}

/** Why a sense sees nothing at the moment. */
data class Blind(val why: String, val fix: Fix? = null)

/** What the phone can notice right now. A null means that nothing stands in the way. */
data class Eyes(
    val phone: Snapshot, val memory: Memory, val sim: Sim?,
    val lookout: Blind? = null, val home: Blind? = null, val tags: Blind? = null, val watch: Blind? = null, val guard: Blind? = null, val turning: Blind? = null,
)

private class NotPossible(why: String) : Exception(why)

private class Attack(
    val id: String, val name: String,
    /** What a miss means, and what helps. */
    val missed: String,
    val pace: String, val blind: Blind?, val imitate: () -> Finding?,
)

private const val BROKEN = "It should have been noticed, so this rule does not work here."
private const val APPS_PACE = "Apps and settings are checked about every 15 minutes."
private const val LOOKOUT_PACE = "The lookout looks about every 10 minutes, and when you join a Wi-Fi."
private const val GUARD_PACE = "This works only while you have started the guard."
private const val SIM_PACE = "This takes about a minute."

/** Made-up things carry this name, so that nobody takes them for real ones. */
private const val MARK = "SENTINEL-X-DRILL"
private const val MINUTE_MS = 60_000L

/** No Android calls, so that every imitation can be tested with made-up phones. */
private fun attacks(eyes: Eyes, now: Long): List<Attack> {
    val today: LocalDate = Instant.ofEpochMilli(now).atZone(ZoneId.systemDefault()).toLocalDate()

    // --- Apps. The list is the real one, with one app more.
    val phone = eyes.phone
    val known = phone.apps.orEmpty().associate { it.id to it.signers }
    val noApps = if (phone.apps == null) Blind("The list of installed apps could not be read, so no app is judged.") else null
    val evil = InstalledApp("app.sentinelx.drill", MARK, "1", Origin.OUTSIDE, null, true, emptyList(), emptySet(), setOf("made up"), setOf("made up"))
    fun installed(app: InstalledApp, before: Map<String, Set<String>> = known) =
        Rules.judge(phone.copy(apps = phone.apps.orEmpty() + app), before, today).filter { it.app == app.id }.minByOrNull { it.level }
    fun app(id: String, name: String, missed: String = BROKEN, imitate: () -> Finding?) = Attack(id, name, missed, APPS_PACE, noApps, imitate)

    // --- The own Wi-Fi, as the lookout knows it.
    val memory = eyes.memory
    val home = memory.homes.maxByOrNull { h -> h.devices.maxOfOrNull { it.lastAt } ?: 0 }
    val noHome = eyes.lookout ?: eyes.home ?: if (home == null) Blind("The lookout does not know your Wi-Fi yet. Join it, and say under Around that it is yours.", Fix.AROUND) else null
    val learning = home?.takeIf { now < it.learnedAt }?.let { Blind("The lookout learns until ${moment(it.learnedAt)} who belongs on your Wi-Fi, and takes everybody who joins before that for known. After that it warns you.", Fix.WAIT) }
    fun row(ip: String, mac: String) = "$ip dev wlan0 lladdr $mac REACHABLE"
    fun onWifi(stranger: String, router: String? = null): Finding? {
        val (door, real) = home!!.doors.entries.firstOrNull() ?: throw NotPossible("The lookout has not seen your router yet.")
        val gateway = home.devices.firstOrNull { it.mac == real }?.ip ?: "192.168.1.1"
        val all = neighbourTable((listOf(row(gateway, router ?: real)) + home.devices.filter { it.mac != real }.map { row(it.ip, it.mac) } + stranger).joinToString("\n"))
        return memory.met(home.name, door, all.first { it.ip == gateway }, all, emptyMap(), now).second.firstOrNull()
    }
    fun wifi(id: String, name: String, blind: Blind?, missed: String = BROKEN, imitate: () -> Finding?) = Attack(id, name, missed, LOOKOUT_PACE, blind, imitate)

    // --- A day out with a tag. The places are made up, and the ones of today are left out.
    fun trip(address: (Int) -> String): Finding? {
        var m = memory.copy(spots = emptyList(), trails = emptyList(), here = null)
        val found = (0..3).flatMap { stop ->
            val at = now - (3 - stop) * 15 * MINUTE_MS
            m = m.arrive((1..6).map { "$MARK $stop $it" }, at)
            val signal = Advert(address(stop), -60, makers = mapOf(0x004C to byteArrayOf(0x12, 0x19, 0x10)))
            m.heard(listOf(bluetooth(signal)), at).also { m = it.first }.second
        }
        return found.firstOrNull()
    }

    // --- The guard, with its clock and its sensor made up. The alarm itself stays silent.
    val flat = Force(0.1f, 0.2f, 9.8f)
    fun guarded(happens: GuardSteps.(at: Long) -> Unit): Finding? {
        val steps = GuardSteps()
        var at = 0L
        steps.start(at)
        while (steps.phase == Phase.WAITING && at < MINUTE_MS) {
            at += 200
            steps.moved(at, flat, covered = false, locked = true)
        }
        repeat(100) {
            at += 200
            steps.happens(at)
            steps.tick(at, locked = true, inCall = false)
        }
        return if (steps.alarms > 0) movedFinding(now, steps.cause!!, steps.alarms) else null
    }
    fun guard(id: String, name: String, missed: String = BROKEN, imitate: () -> Finding?) = Attack(id, name, missed, GUARD_PACE, eyes.watch ?: eyes.guard, imitate)
    fun sim(id: String, name: String, missed: String = BROKEN, after: (Sim) -> Sim) = Attack(id, name, missed, SIM_PACE, eyes.watch) {
        val before = eyes.sim?.takeIf { s -> s.slots.any { it == true } } ?: throw NotPossible("Android reports no SIM card in this phone.")
        simChange(before, after(before))?.let { simFinding(it, now) }
    }

    return listOf(
        app("spy_app", "A hidden app that reads your messages and listens") {
            installed(evil.copy(visible = false, granted = listOf("SMS", "microphone", "location")))
        },
        app("screen_app", "A banking trojan that reads and controls the screen") { installed(evil.copy(powers = setOf(Power.ACCESSIBILITY))) },
        app("fake_system", "An app that pretends to be a part of Android") { installed(evil.copy(name = "Google Play Services")) },
        app("replaced_app", "An app is swapped for a copy from another maker") { installed(evil, known + (evil.id to setOf("its real maker"))) },
        Attack(
            "certificate", "Somebody adds a certificate that can open encrypted traffic", BROKEN, APPS_PACE,
            if (phone.certificates == null) Blind("The added certificates could not be read, so none is noticed.") else null,
        ) {
            Rules.judge(phone.copy(certificates = phone.certificates.orEmpty() + UserCertificate(MARK, MARK)), known, today).firstOrNull { it.rule == "phone.certificate" && MARK in it.identity }
        },
        app("plain_app", "A harmless-looking app from a link in a message") { installed(evil) },
        app(
            "store_app", "A bad app that came from Google Play",
            "Apps from a known store are not judged, or every messenger would warn you. Keep Google Play Protect on, and look now and then under Apps at what each one may use.",
        ) { installed(evil.copy(origin = Origin.STORE, installer = "Google Play", granted = listOf("SMS", "microphone", "location", "contacts"), powers = setOf(Power.ACCESSIBILITY))) },

        wifi("wifi_stranger", "A stranger's device joins your Wi-Fi", noHome ?: learning) { onWifi(row("192.168.1.250", "a4:00:d1:11:00:01")) },
        wifi("wifi_router", "A device on your Wi-Fi poses as your router, to read along", noHome) { onWifi("", router = "a4:00:d1:11:00:02") },
        wifi("wifi_open_copy", "An open copy of a Wi-Fi that you use", eyes.lookout) {
            memory.joins(MARK, lock("[WPA2-PSK-CCMP][ESS]"), false).first.joins(MARK, lock("[ESS]"), false).second.firstOrNull()
        },
        wifi("wifi_weak", "A Wi-Fi whose protection is easy to break", eyes.lookout) { memory.joins(MARK, lock("[WEP][ESS]"), false).second.firstOrNull() },
        wifi(
            "wifi_copied_address", "An intruder copies the address of a device that you know", noHome,
            "Your phone tells devices apart by their hardware address, and that can be copied. If you suspect somebody, change the Wi-Fi password in your router.",
        ) {
            val victim = home!!.devices.firstOrNull { it.mac !in home.doors.values } ?: throw NotPossible("Besides the router, no device on your Wi-Fi is known yet.")
            onWifi(row("192.168.1.250", victim.mac))
        },
        wifi(
            "wifi_closed_copy", "A copy of your Wi-Fi that knows your password", noHome,
            "To your phone it looks like a repeater of yours. Give the password only to people you trust, or use the guest network of your router for visitors.",
        ) {
            val (joined, found) = memory.joins(home!!.name, Lock.GOOD, false)
            val router = Neighbour("192.168.1.1", "a4:00:d1:11:00:02")
            found.firstOrNull() ?: if (joined.sameHome(home.name, router.mac)) joined.met(home.name, MARK, router, listOf(router), emptyMap(), now).second.firstOrNull() else null
        },

        wifi("tag", "A hidden AirTag travels with you", eyes.lookout ?: eyes.tags) { trip { MARK } },
        wifi(
            "tag_changing", "A tag that was altered to change its address all the time", eyes.lookout ?: eyes.tags,
            "Each time it looks like another tag. A tracker with its own SIM card is not heard at all. If you feel followed, search your bag and car by hand.",
        ) { trip { "$MARK $it" } },

        guard("guard_taken", "A thief picks up the guarded phone") { guarded { moved(it, Force(5f, 5f, 6.8f), covered = false, locked = true) } },
        guard("guard_unplugged", "A thief pulls out the charger of the guarded phone") { guarded { moved(it, flat, covered = false, locked = true); unplugged(it) } },
        Attack("guard_turned", "Somebody takes the guarded phone away level, and turns around with it", BROKEN, GUARD_PACE, eyes.watch ?: eyes.guard ?: eyes.turning) {
            guarded { moved(it, flat, covered = false, locked = true); spun(it, Force(0f, 0f, 0.6f)) }
        },
        guard(
            "guard_level", "Somebody carries the guarded phone away level and in a straight line",
            "The guard notices tilting and turning, not gliding, or every truck outside would set it off. Lean the phone on something or leave it in a pocket, so that taking it tilts it.",
        ) { guarded { moved(it, Force(0.3f, 0.1f, if (it / 1_000 % 2 == 0L) 10.4f else 9.2f), covered = false, locked = true) } },
        sim("sim_out", "A thief takes out the SIM card") { s -> s.copy(slots = s.slots.map { false }, operator = null) },
        sim(
            "sim_same", "Somebody swaps the SIM card for one of the same operator",
            "Android does not tell apps which card it is. A SIM PIN, set in the phone's security settings, makes your own card useless to a thief.",
        ) { it },
    )
}

/** What nobody should imitate on a phone in use. */
private val NEVER = listOf(
    Imitation("link", "A message or call that talks you into something", Outcome.UNTRIED, "No app can judge that for you. Nobody honest asks for a one-time code."),
    Imitation("pin", "Somebody who knows your PIN", Outcome.UNTRIED, "To the phone, whoever knows it is you."),
    Imitation("spy", "An app secretly uses the camera or microphone", Outcome.UNTRIED, "The drill would have to use yours. Android does not tell this app when another one does it."),
    Imitation("hole", "Malware that gets in through a hole in Android", Outcome.UNTRIED, "The drill would have to break in. Only system updates close such holes."),
)

/** Every imitation, one after the other. [show] gets each result and how many there are. */
fun drill(eyes: Eyes, now: Long, show: (Imitation, Int) -> Unit = { _, _ -> }): List<Imitation> {
    val all = attacks(eyes, now)
    return all.map { attack -> attempt(attack).also { show(it, all.size) } } + NEVER
}

private fun attempt(a: Attack): Imitation {
    // Nothing looks for it at the moment, so a real one would pass.
    if (a.blind != null) {
        // What gets past in any case must not look as if a switch would help.
        return if (a.missed == BROKEN) Imitation(a.id, a.name, Outcome.MISSED, a.blind.why, a.blind.fix) else Imitation(a.id, a.name, Outcome.MISSED, a.missed)
    }
    val said = try {
        a.imitate()
    } catch (e: NotPossible) {
        return Imitation(a.id, a.name, Outcome.UNTRIED, e.message.orEmpty())
    } catch (e: Exception) {
        return Imitation(a.id, a.name, Outcome.UNTRIED, "The drill itself failed here (${e.javaClass.simpleName}).")
    }
    if (said == null) return Imitation(a.id, a.name, Outcome.MISSED, a.missed)
    val told = if (said.level == Level.SUSPICIOUS || said.rule in Rules.TELL) "" else " It is only listed under Safety, without a notification."
    return Imitation(a.id, a.name, Outcome.CAUGHT, "It said: ${said.title.replace(MARK, "the made-up one")}.$told ${a.pace}")
}

class DrillState(context: Context) {
    private val prefs = context.getSharedPreferences("drill", Context.MODE_PRIVATE)

    /** Only the last one counts. */
    var last: DrillReport?
        get() = prefs.getString("last", null)?.let { runCatching { DrillReport.of(JSONObject(it)) }.getOrNull() }
        set(value) = prefs.edit().putString("last", value?.toJson()?.toString()).apply()
}

/** The drill on this phone, as it is set up now. Blocking. */
class Drill(private val context: Context) {
    fun run(show: (Imitation, Int) -> Unit = { _, _ -> }): DrillReport {
        val eyes = eyes()
        val results = drill(eyes, System.currentTimeMillis(), show)
        val report = DrillReport(System.currentTimeMillis(), results, warnings(eyes))
        // Whether a warning reaches the screen is part of the protection, so a real notification is shown.
        val shown = Alerts(context).drill("${report.summary} A real warning arrives like this one.")
        return (if (shown) report else report.copy(warnings = listOf("Android did not show the notification of this drill, so a real warning would not reach you either. Allow notifications for this app.") + report.warnings))
            .also { DrillState(context).last = it }
    }

    private fun eyes(): Eyes {
        val lookout = LookoutState(context)
        val senses = Scanner(context).senses()
        val watch = WatchState(context)
        val lockSet = context.getSystemService(KeyguardManager::class.java).isDeviceSecure
        val watching = when {
            !watch.on -> Blind("Anti-theft is off, so nothing looks for this. Turn it on under Guard.", Fix.GUARD)
            !WatchService.now.value.running -> Blind("Android stopped the anti-theft watch. Open Guard to see whether it is back.", Fix.GUARD)
            else -> null
        }
        val answered = if (watching == null && lockSet) testSensors(context, 1_500) else emptyMap()
        return Eyes(
            PhoneReader(context).read(), if (lookout.on) lookout.memory else Memory(), readSim(context),
            lookout = when {
                !lookout.on -> Blind("The lookout is off, so nothing looks for this. Turn it on under Around.", Fix.AROUND)
                !senses.allowed -> Blind("The app may not use the location, and then Android hides everything nearby. Allow it under Around.", Fix.AROUND)
                !senses.location -> Blind("Location is switched off, and then Android hides everything nearby. Switch it on.", Fix.AROUND)
                !LookoutService.now.value.running -> Blind("Android stopped the lookout. Open Around to see whether it is back.", Fix.AROUND)
                else -> null
            },
            home = if (Build.VERSION.SDK_INT >= 33) Blind("Android 13 and later hide who is on the Wi-Fi, so nobody there is noticed.") else null,
            tags = if (!senses.bluetooth) Blind("Bluetooth is off, so tags cannot be heard. Turn it on and leave it on.", Fix.BLUETOOTH) else null,
            watch = watching,
            // Whether the sensor answers is measured now, because being listed means little.
            guard = when {
                watching != null -> null
                !lockSet -> Blind("Without a screen lock the guard cannot tell you from others. Set a PIN in the phone's settings.", Fix.GUARD)
                (answered["accelerometer"] ?: 0) == 0 -> Blind("The motion sensor did not answer, so the guard would notice nothing.")
                else -> null
            },
            turning = when {
                answered.isEmpty() || (answered["gyroscope"] ?: answered["magnetometer"] ?: 0) > 0 -> null
                else -> Blind("This phone has no gyroscope or compass that answers, so turning it while it stays level is not noticed.")
            },
        )
    }

    /** Why a real attack could pass although the drill noticed the imitated one. */
    private fun warnings(eyes: Eyes): List<String> = buildList {
        if (!context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)) {
            add("Battery saving is on for this app, so Android may delay or stop its checks. Turn it off under Safety, Battery settings.")
        }
        if (eyes.lookout != null) return@buildList
        val last = LookoutState(context).last
        if (last != null && System.currentTimeMillis() - last.at > LookoutService.LATE_MS) add("The lookout last looked ${ago(last.at)}. It should look every 10 minutes, so Android holds it back.")
        // What was switched on again since then is judged by the drill itself.
        last?.missing.orEmpty().filterNot { "Bluetooth is off" in it || it.startsWith("Location") || "permission" in it }.forEach { add("At its last look the lookout said: $it") }
    }
}
