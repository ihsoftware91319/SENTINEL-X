package app.sentinelx.agent

import android.Manifest
import android.app.ActivityManager
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.net.TrafficStats
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.provider.Settings
import android.telephony.TelephonyManager
import androidx.biometric.BiometricManager
import org.json.JSONArray
import org.json.JSONObject

enum class Status {
    AVAILABLE, LIMITED, UNAVAILABLE, PERMISSION_REQUIRED, HARDWARE_REQUIRED, OS_RESTRICTED,
    FUTURE_COMPATIBLE, NOT_TESTED,
}

data class Capability(val key: String, val status: Status, val detail: String, val data: JSONObject = JSONObject()) {
    fun toJson(): JSONObject = JSONObject()
        .put("key", key).put("status", status.name).put("detail", detail.take(500)).put("data", data)
}

/** What this phone can support. Each check only reads, and a failed check is reported as NOT_TESTED. */
class Probes(private val context: Context, private val keyStorage: String?, private val checked: CheckInfo? = null) {
    private val packages: PackageManager = context.packageManager

    private fun granted(permission: String) =
        context.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED

    fun detect(): List<Capability> = listOf(
        check("system.info") { info() },
        check("security.config") { security() },
        check("identity.key") { key() },
        check("biometric.prompt") { biometric() },
        check("sensors.motion") { motion() },
        check("sensors.registry") { registry() },
        check("presence.estimate") { presence() },
        check("theft.guard") { guarding() },
        check("around.lookout") { lookout() },
        check("bluetooth.companion") { bluetooth() },
        check("location.gps") { location() },
        check("telephony.sim") { sim() },
        check("notifications.post") { notifications() },
        check("guard.local") { guard() },
        check("agent.drill") {
            DrillState(context).last?.let { result(Status.AVAILABLE, it.summary, it.toJson()) }
                ?: result(Status.NOT_TESTED, "No attack drill has run on this phone yet.")
        },
        check("apps.inventory") { apps() },
        check("net.vpn") {
            val live = NamesService.now.value
            // Only that it runs. Which names were asked for stays on the phone.
            when {
                !live.running -> result(Status.PERMISSION_REQUIRED, "Off until you turn it on in the app, under \"What your apps talk to\". Android asks you first.")
                live.hidden -> result(Status.LIMITED, "On, but Private DNS hides the names from it.", JSONObject().put("on", true))
                Build.VERSION.SDK_INT < 29 -> result(Status.LIMITED, "Notes which names are asked for. Android 9 does not tell which app asks.", JSONObject().put("on", true))
                else -> result(Status.AVAILABLE, "Notes which names each app asks for, and refuses those you blocked. The names stay on the phone.", JSONObject().put("on", true))
            }
        },
        check("net.usage") {
            if (TrafficStats.getTotalRxBytes() == TrafficStats.UNSUPPORTED.toLong()) result(Status.UNAVAILABLE, "This phone does not report traffic totals.")
            else if (mayReadUsage(context)) result(Status.AVAILABLE, "Phone totals, and on the phone also the totals of each app.")
            else result(Status.LIMITED, "Phone totals are readable. Totals for each app need usage access.")
        },
        check("power.battery") {
            if (battery() == null) result(Status.UNAVAILABLE, "Android reported no battery state.")
            else result(Status.AVAILABLE, "Battery level and charging state are readable.")
        },
    )

    private class Outcome(val status: Status, val detail: String, val data: JSONObject)

    private fun result(status: Status, detail: String, data: JSONObject = JSONObject()) = Outcome(status, detail, data)

    private fun check(key: String, block: () -> Outcome): Capability = try {
        block().let { Capability(key, it.status, it.detail, it.data) }
    } catch (_: SecurityException) {
        Capability(key, Status.PERMISSION_REQUIRED, "Android denied access.")
    } catch (e: Exception) {
        Capability(key, Status.NOT_TESTED, "The check failed: ${e.javaClass.simpleName}")
    }

    private fun info() = result(
        Status.AVAILABLE, "Android ${Build.VERSION.RELEASE}, API level ${Build.VERSION.SDK_INT}.",
        JSONObject().put("api_level", Build.VERSION.SDK_INT).put("build", Build.DISPLAY),
    )

    private fun security(): Outcome {
        val lock = context.getSystemService(KeyguardManager::class.java).isDeviceSecure
        val encryption = context.getSystemService(DevicePolicyManager::class.java).storageEncryptionStatus
        val encrypted = encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
            encryption == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER
        val debugging = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        return result(
            Status.AVAILABLE,
            "Screen lock ${if (lock) "is set" else "is NOT set"}. Security patch ${Build.VERSION.SECURITY_PATCH}.",
            JSONObject().put("screen_lock", lock).put("security_patch", Build.VERSION.SECURITY_PATCH)
                .put("storage_encrypted", encrypted).put("usb_debugging", debugging),
        )
    }

    private fun guard(): Outcome {
        if (checked == null) return result(Status.NOT_TESTED, "The first check has not finished.")
        val data = JSONObject().put("checked_at", time(checked.at)).put("read", JSONArray(checked.read))
            .put("missing", JSONArray(checked.missing)).put("rules", JSONArray(Rules.NAMES.values))
        val gap = checked.gap?.let { (from, to) ->
            data.put("gap_from", time(from)).put("gap_to", time(to))
            " No check ran for ${(to - from) / 3_600_000} hours recently: the phone was off, or its battery saving stopped the app."
        }.orEmpty()
        return if (checked.missing.isEmpty()) result(Status.AVAILABLE, "The app checks this phone by itself, also without a connection.$gap", data)
        else result(Status.LIMITED, "Some checks could not read what they need: ${checked.missing.joinToString("; ")}.$gap", data)
    }

    private fun apps() = when {
        checked == null -> result(Status.NOT_TESTED, "The first check has not finished.")
        checked.read.none { "added app" in it } -> result(Status.UNAVAILABLE, "The list of installed apps could not be read.")
        else -> result(Status.AVAILABLE, "Read on the phone: ${checked.read.first()}. The list stays there. Only findings are sent.")
    }

    private fun key() = when (keyStorage) {
        null -> result(Status.NOT_TESTED, "No device key exists yet.")
        "android_software" -> result(Status.LIMITED, "Android keeps the device key in software on this phone.")
        else -> result(
            Status.AVAILABLE, "The device key is held in secure hardware and cannot be exported.",
            JSONObject().put("storage", keyStorage),
        )
    }

    private fun biometric(): Outcome {
        val locked = AppLock.wanted(context)
        fun answer(status: Status, text: String) = result(status, text + if (locked) " This app asks for your screen lock before it opens." else "", JSONObject().put("app_lock", locked))
        return when (BiometricManager.from(context).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> answer(Status.AVAILABLE, "A strong biometric is enrolled. Android returns only success or failure.")
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> answer(Status.LIMITED, "The sensor works, but no fingerprint or face is enrolled.")
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> answer(Status.HARDWARE_REQUIRED, "No strong biometric sensor was found.")
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> answer(Status.UNAVAILABLE, "The biometric sensor is busy or switched off.")
            else -> answer(Status.NOT_TESTED, "Android could not say whether biometrics work.")
        }
    }

    private fun motion(): Outcome {
        val sensors = context.getSystemService(SensorManager::class.java)
        val present = MOTION.filterValues { sensors.getDefaultSensor(it) != null }.keys
        val missing = MOTION.keys - present
        val data = JSONObject().put("present", JSONArray(present)).put("missing", JSONArray(missing))
        val carried = sensors.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION) != null
        data.put("carry_detector", carried)
        val tested = watch.tested
        val silent = tested?.second.orEmpty().filterValues { it == 0 }.keys
        if (tested != null) data.put("tested_at", time(tested.first)).put("silent", JSONArray(silent.toList()))
        val more = (if (carried) " It can also notice being carried while it sleeps." else " It has no detector for being carried while it sleeps.") + when {
            tested == null -> " Not tested yet whether they answer."
            silent.isEmpty() -> " All of them answered in the test."
            else -> " No answer in the test from: ${silent.joinToString()}."
        }
        return when {
            "accelerometer" !in present -> result(Status.HARDWARE_REQUIRED, "No accelerometer was found.", data)
            missing.isEmpty() && silent.isEmpty() -> result(Status.AVAILABLE, "All five sensors used for motion sensing are present.$more", data)
            missing.isEmpty() -> result(Status.LIMITED, "All five sensors are listed.$more", data)
            else -> result(Status.LIMITED, "Missing: ${missing.joinToString()}.$more", data)
        }
    }

    private val watch by lazy { WatchState(context) }
    private val off = "Off until you turn it on in the app, under Guard."

    private fun presence(): Outcome {
        if (!watch.on) return result(Status.PERMISSION_REQUIRED, off)
        val now = System.currentTimeMillis()
        val found = estimate(watch.signals, now)
        val text = "${found.holder.text}, ${found.confidence} of 100. An estimate from signs, never proof of a person."
        return result(
            if (WatchService.now.value.running) Status.AVAILABLE else Status.LIMITED,
            if (WatchService.now.value.running) text else "Android stopped the watch, so signs may be missing. $text",
            // Not which device was chosen, only that there is one.
            found.toJson(now).put("bluetooth_device_chosen", watch.trusted != null).put("running", WatchService.now.value.running),
        )
    }

    private fun guarding(): Outcome {
        if (context.getSystemService(SensorManager::class.java).getDefaultSensor(Sensor.TYPE_ACCELEROMETER) == null) {
            return result(Status.HARDWARE_REQUIRED, "Guarding needs an accelerometer.")
        }
        if (!watch.on) return result(Status.PERMISSION_REQUIRED, off)
        val live = WatchService.now.value
        val data = JSONObject().put("phase", live.phase.name.lowercase()).put("sound", watch.loud)
        watch.guard?.let { data.put("since", time(it.since)).put("alarms", it.alarms) }
        watch.last?.let {
            data.put(
                "last",
                JSONObject().put("from", time(it.from)).put("to", time(it.to)).put("ended", it.ended).put("battery_from", it.batteryFrom)
                    .put("battery_to", it.batteryTo).put("charged", it.charged).put("alarms", it.alarms),
            )
        }
        watch.stopped?.let { data.put("stopped_from", time(it.first)).put("stopped_to", time(it.second)) }
        return when {
            live.blind -> result(Status.LIMITED, "The motion sensor stops answering while the screen is off, so the guard does not work.", data)
            watch.stopped != null -> result(Status.LIMITED, "Android stopped the guard for a while. Battery saving is the usual reason.", data)
            !live.running -> result(Status.LIMITED, "Android stopped the watch. Open the app to start it again.", data)
            watch.guard != null -> result(Status.AVAILABLE, "The guard is on.", data)
            else -> result(Status.AVAILABLE, "Ready. You start the guard in the app when you put the phone down.", data)
        }
    }

    private fun lookout(): Outcome {
        val state = LookoutState(context)
        if (!state.on) return result(Status.PERMISSION_REQUIRED, "Off until you turn it on in the app, under Around.")
        val last = state.last
        // Only when and what, not who is near or where.
        val data = JSONObject().put("running", LookoutService.now.value.running)
        last?.let { data.put("looked_at", time(it.at)).put("missing", JSONArray(it.missing)) }
        return when {
            last == null -> result(Status.NOT_TESTED, "On. The first look has not finished.", data)
            !LookoutService.now.value.running -> result(Status.LIMITED, "Android stopped the lookout. Open the app to start it again.", data)
            System.currentTimeMillis() - last.at > LookoutService.LATE_MS -> result(Status.LIMITED, "On, but Android holds the looks back. Battery saving is the usual reason.", data)
            last.missing.isNotEmpty() -> result(Status.LIMITED, "On, with gaps: ${last.missing.joinToString(" ")}", data)
            else -> result(Status.AVAILABLE, "Looks for new devices on your Wi-Fi, tags that move with you and risky Wi-Fi, about every 10 minutes.", data)
        }
    }

    private fun registry(): Outcome {
        val all = context.getSystemService(SensorManager::class.java).getSensorList(Sensor.TYPE_ALL)
        if (all.isEmpty()) return result(Status.HARDWARE_REQUIRED, "Android reports no sensors.")
        val rows = JSONArray()
        all.take(80).forEach { s ->
            rows.put(
                JSONObject()
                    .put("name", s.name.take(80)).put("vendor", s.vendor.take(80))
                    .put("type", s.stringType.removePrefix("android.sensor.").take(80))
                    .put("max_range", finite(s.maximumRange)).put("resolution", finite(s.resolution))
                    .put("power_ma", finite(s.power))
                    // Zero means "reports on change", which has no fixed rate.
                    .put("max_rate_hz", if (s.minDelay > 0) 1_000_000 / s.minDelay else JSONObject.NULL),
            )
        }
        return result(Status.AVAILABLE, "${all.size} sensors listed by Android.", JSONObject().put("sensors", rows))
    }

    /** JSON has no NaN or infinity, and some drivers report them. */
    private fun finite(value: Float): Any = if (value.isFinite()) value.toDouble() else JSONObject.NULL

    private fun bluetooth(): Outcome {
        val adapter = context.getSystemService(BluetoothManager::class.java)?.adapter
        return when {
            adapter == null -> result(Status.HARDWARE_REQUIRED, "No Bluetooth adapter was found.")
            !packages.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE) -> result(Status.LIMITED, "Bluetooth is present without low energy support.")
            !mayUseBluetooth(context) -> result(Status.PERMISSION_REQUIRED, "Bluetooth low energy is present. Android asks you when you choose a device under Guard.")
            watch.trusted == null -> result(Status.LIMITED, "Paired devices can be watched for being connected. None is chosen.")
            else -> result(Status.AVAILABLE, "Whether the device you chose is connected is a sign that you are near. Nothing is read from it.")
        }
    }

    private fun location() = when {
        !packages.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS) -> result(Status.HARDWARE_REQUIRED, "No GPS receiver was found.")
        granted(Manifest.permission.ACCESS_FINE_LOCATION) -> result(Status.AVAILABLE, "GPS is present. The permission is used only to look for devices around the phone. The position is not read.")
        else -> result(Status.PERMISSION_REQUIRED, "GPS is present. Location is not requested until you turn that feature on.")
    }

    private fun sim(): Outcome {
        val telephony = context.getSystemService(TelephonyManager::class.java)
        return if (telephony == null || telephony.phoneType == TelephonyManager.PHONE_TYPE_NONE) {
            result(Status.HARDWARE_REQUIRED, "This device has no mobile radio.")
        } else {
            result(Status.LIMITED, "SIM presence and the operator are readable. Android hides the SIM serial number from normal apps.")
        }
    }

    private fun notifications(): Outcome =
        if (Build.VERSION.SDK_INT >= 33 && !granted(Manifest.permission.POST_NOTIFICATIONS)) {
            result(Status.PERMISSION_REQUIRED, "Android asks you before this app may notify.")
        } else {
            result(Status.AVAILABLE, "Notifications can be posted.")
        }

    private fun battery(): Intent? =
        context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
            ?.takeIf { it.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) >= 0 && it.getIntExtra(BatteryManager.EXTRA_SCALE, 0) > 0 }

    /** One heartbeat. Android 8 and later hide total CPU use from apps, so it is null. */
    fun reading(): JSONObject {
        val memory = ActivityManager.MemoryInfo().also(context.getSystemService(ActivityManager::class.java)::getMemoryInfo)
        val disk = StatFs(Environment.getDataDirectory().path)
        val battery = battery()
        val sent = TrafficStats.getTotalTxBytes()
        val received = TrafficStats.getTotalRxBytes()
        return JSONObject()
            .put("cpu_percent", JSONObject.NULL)
            .put("memory_percent", share(memory.totalMem - memory.availMem, memory.totalMem))
            .put("memory_total_bytes", memory.totalMem)
            .put("disk_percent", share(disk.totalBytes - disk.availableBytes, disk.totalBytes))
            .put("disk_total_bytes", disk.totalBytes)
            .put("battery_percent", battery?.let { share(it.getIntExtra(BatteryManager.EXTRA_LEVEL, 0).toLong(), it.getIntExtra(BatteryManager.EXTRA_SCALE, 100).toLong()) } ?: JSONObject.NULL)
            .put("battery_charging", battery?.let { it.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) != 0 } ?: JSONObject.NULL)
            .put("net_sent_bytes", if (sent >= 0) sent else JSONObject.NULL)
            .put("net_recv_bytes", if (received >= 0) received else JSONObject.NULL)
            .put("uptime_seconds", SystemClock.elapsedRealtime() / 1000)
    }

    private fun share(part: Long, whole: Long): Any =
        if (whole <= 0) JSONObject.NULL else (part * 1000 / whole / 10.0).coerceIn(0.0, 100.0)

}

val MOTION = linkedMapOf(
    "accelerometer" to Sensor.TYPE_ACCELEROMETER, "gyroscope" to Sensor.TYPE_GYROSCOPE, "proximity" to Sensor.TYPE_PROXIMITY,
    "light" to Sensor.TYPE_LIGHT, "magnetometer" to Sensor.TYPE_MAGNETIC_FIELD,
)
