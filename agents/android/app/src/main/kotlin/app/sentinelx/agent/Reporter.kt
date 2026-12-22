package app.sentinelx.agent

import android.content.Context
import android.os.Build
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.io.IOException
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONObject

/** Enrolls and reports. Blocking: call it from a background thread. */
class Reporter(private val context: Context) {
    val state = LocalState(context)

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
        ReportWorker.schedule(context)
    }

    /** Sends capabilities and one reading. Remembers the outcome for the screen. */
    @Synchronized
    fun report() {
        val enrollment = state.enrollment ?: return
        try {
            val signer = KeystoreSigner.load() ?: throw IOException("The device key is missing. Forget this phone and enroll it again.")
            val client = SentinelClient(enrollment.server, enrollment.pin, signer, enrollment.deviceId)
            val probes = Probes(context, signer.storage)
            val capabilities = JSONArray().apply { probes.detect().forEach { put(it.toJson()) } }
            client.send(
                "PUT", "capabilities",
                JSONObject().put("agent_version", BuildConfig.VERSION_NAME).put("os_version", osVersion).put("capabilities", capabilities),
            )
            client.send("POST", "heartbeat", probes.reading())
            state.lastReport = LastReport(System.currentTimeMillis(), null)
        } catch (e: IOException) {
            if ((e as? ServerException)?.code == "device_revoked") {
                state.revoked = true
                ReportWorker.cancel(context)
            }
            state.lastReport = LastReport(System.currentTimeMillis(), e.message ?: e.javaClass.simpleName)
            throw e
        }
    }

    /** Clears the enrollment first, so a failing system service cannot keep the phone reporting. */
    fun forget() {
        state.enrollment = null
        KeystoreSigner.delete()
        ReportWorker.cancel(context)
    }
}

/** Fifteen minutes is the shortest period Android allows, and battery savers may stretch it. */
class ReportWorker(context: Context, params: WorkerParameters) : Worker(context, params) {
    override fun doWork(): Result = try {
        Reporter(applicationContext).report()
        Result.success()
    } catch (e: ServerException) {
        if (e.status >= 500) Result.retry() else Result.failure()
    } catch (_: IOException) {
        Result.retry()
    }

    companion object {
        private const val NAME = "report"

        fun schedule(context: Context) {
            val request = PeriodicWorkRequestBuilder<ReportWorker>(15, TimeUnit.MINUTES)
                .setConstraints(Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build())
                .build()
            WorkManager.getInstance(context).enqueueUniquePeriodicWork(NAME, ExistingPeriodicWorkPolicy.UPDATE, request)
        }

        fun cancel(context: Context) {
            WorkManager.getInstance(context).cancelUniqueWork(NAME)
        }
    }
}
