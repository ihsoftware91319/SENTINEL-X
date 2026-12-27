package app.sentinelx.agent

import android.content.Context
import android.os.Build
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.io.IOException
import java.net.URI
import java.time.OffsetDateTime
import java.time.format.DateTimeParseException
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

/** Enrolls and reports. Blocking: call it from a background thread. */
class Reporter(private val context: Context, private val near: () -> List<String> = ::wifiNeighbours) {
    val state = LocalState(context)
    private val history get() = History.of(context)

    private val osVersion = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})"

    fun enroll(server: String, pin: String, code: String) {
        val signer = KeystoreSigner.create()
        val name = "${Build.MANUFACTURER} ${Build.MODEL}".trim().take(80).ifEmpty { "Android phone" }
        val answer = SentinelClient(server, pin, signer).send(
            "POST", "enroll",
            JSONObject().put("code", code.trim()).put("name", name).put("platform", "android")
                .put("manufacturer", Build.MANUFACTURER.take(120)).put("model", Build.MODEL.take(120))
                .put("os_version", osVersion).put("agent_version", BuildConfig.VERSION_NAME)
                .put("public_key", signer.publicKeyPem).put("key_storage", signer.storage),
        )
        state.enrollment = Enrollment(server, pin, answer.getString("device_id"), name)
    }

    /** Follows the computer to a new address. The certificate must be the one confirmed at enrollment. */
    fun move(address: String) {
        val enrollment = state.enrollment ?: return
        val server = normalizeServer(address)
        require(fetchFingerprint(server) == enrollment.pin) { "That is not the computer you enrolled with. Nothing was changed." }
        state.enrollment = enrollment.copy(server = server)
    }

    /** Looks for the laptop on this Wi-Fi, whichever it is. Only when the owner asks. */
    fun find() {
        val enrollment = state.enrollment ?: return
        requireNotNull(search(enrollment, near())) {
            "The laptop was not found on this Wi-Fi. Check that it is on, that SENTINEL X runs there, and that both are on the same Wi-Fi."
        }
    }

    private fun search(enrollment: Enrollment, addresses: List<String>): Enrollment? {
        state.searchedAt = System.currentTimeMillis()
        val port = URI.create(enrollment.server).port.takeIf { it > 0 } ?: 443
        val server = findComputer(addresses, port, enrollment.pin) ?: return null
        return enrollment.copy(server = server).also { state.enrollment = it }
    }

    /** The same laptop at a new address, or null. */
    private fun follow(enrollment: Enrollment, eager: Boolean): Enrollment? {
        val addresses = near()
        val host = URI.create(enrollment.server).host
        return if (maySearch(host, addresses, eager, state.searchedAt, System.currentTimeMillis())) search(enrollment, addresses) else null
    }

    /**
     * Sends capabilities, one reading and what waits. Remembers the outcome for the screen. If the laptop does not answer, it is
     * looked for once. `eager` is for an owner who is waiting at the screen.
     */
    @Synchronized
    fun report(eager: Boolean = false) {
        val enrollment = state.enrollment ?: return
        try {
            val signer = KeystoreSigner.load() ?: throw IOException("The device key is missing. Forget this phone and enroll it again.")
            try {
                send(enrollment, signer)
            } catch (e: IOException) {
                // Whoever refuses has the right certificate, so the address is right.
                if (e is ServerException) throw e
                send(follow(enrollment, eager) ?: throw e, signer)
            }
            state.lastReport = LastReport(System.currentTimeMillis(), null)
            WatchState(context).run { if (on) change { it.copy(laptopAt = System.currentTimeMillis()) } }
        } catch (e: IOException) {
            // The phone keeps checking itself. Only reporting ends.
            if ((e as? ServerException)?.code == "device_revoked") state.revoked = true
            state.lastReport = LastReport(System.currentTimeMillis(), e.message ?: e.javaClass.simpleName)
            throw e
        }
    }

    private fun send(enrollment: Enrollment, signer: KeystoreSigner) {
        val client = SentinelClient(enrollment.server, enrollment.pin, signer, enrollment.deviceId)
        val probes = Probes(context, signer.storage, history.checked())
        val capabilities = JSONArray().apply { probes.detect().forEach { put(it.toJson()) } }
        client.send(
            "PUT", "capabilities",
            JSONObject().put("agent_version", BuildConfig.VERSION_NAME).put("os_version", osVersion).put("capabilities", capabilities),
        )
        client.send("POST", "heartbeat", probes.reading())
        catchUp(client, history, enrollment.deviceId)
    }

    /** Clears the enrollment first, so a broken keystore cannot keep the phone reporting. */
    fun forget() {
        state.enrollment = null
        KeystoreSigner.delete()
    }
}

private const val EVENTS_PER_REQUEST = 50

/** Sends every event that waits, then takes over the owner's verdicts. */
fun catchUp(client: SentinelClient, history: History, deviceId: String) {
    history.belongsTo(deviceId)
    var answer: JSONObject? = null
    do {
        val events = history.waiting(EVENTS_PER_REQUEST)
        answer = deliver(client, history, events) ?: answer
    } while (events.size == EVENTS_PER_REQUEST)
    // The backend also signs this for computers that reach it without TLS. Here the pinned
    // certificate already proves who answers, and Android 9 cannot check that kind of signature.
    val verdicts = answer ?: return
    try {
        val data = JSONObject(verdicts.getString("payload"))
        if (data.getString("purpose") != "SENTINELX-VERDICTS-V1" || data.getString("device") != deviceId) {
            throw ServerException(502, "not_our_server", "The answer is meant for another device.")
        }
        val given = data.getJSONObject("verdicts")
        history.judged(
            instant(data.getString("issued")),
            given.keys().asSequence().map { key -> given.getJSONArray(key).let { Verdict(key, it.getString(0), instant(it.getString(1))) } }.toList(),
        )
    } catch (e: JSONException) {
        throw ServerException(502, "unreadable", "The server sent an unreadable answer.")
    } catch (e: DateTimeParseException) {
        throw ServerException(502, "unreadable", "The server sent an unreadable time.")
    }
}

private fun instant(text: String) = OffsetDateTime.parse(text).toInstant().toEpochMilli()

private fun deliver(client: SentinelClient, history: History, events: List<Event>): JSONObject? {
    val answer = try {
        client.send("POST", "events", JSONObject().put("events", JSONArray(events.map { it.report() })))
    } catch (e: ServerException) {
        if (e.status !in setOf(413, 422) || events.isEmpty()) throw e
        // One event the server refuses must not hold up the others. It stays in the history here.
        if (events.size == 1) return null.also { history.confirmed(events) }
        return events.mapNotNull { deliver(client, history, listOf(it)) }.lastOrNull()
    }
    history.confirmed(events)
    return answer
}

/**
 * Checks this phone, then reports if it can. Needs no network, because the checks do not.
 * Fifteen minutes is the shortest period Android allows, and battery savers may stretch it.
 */
class CheckWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result {
        WatchService.ensure(applicationContext)
        LookoutService.ensure(applicationContext, visible = false)
        Guard(applicationContext).check()
        val reporter = Reporter(applicationContext)
        if (reporter.state.enrollment != null && !reporter.state.revoked) {
            try {
                reporter.report()
            } catch (_: IOException) {
                // Normal away from home. What was found waits, and the next check tries again.
            }
        }
        return Result.success()
    }

    companion object {
        const val NAME = "check"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<CheckWorker>(15, TimeUnit.MINUTES).build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.UPDATE, request)
        }
    }
}
