package app.sentinelx.agent

import android.Manifest
import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.hardware.TriggerEvent
import android.hardware.TriggerEventListener
import android.media.AudioAttributes
import android.media.AudioManager
import android.media.MediaPlayer
import android.media.RingtoneManager
import android.media.ToneGenerator
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.telephony.TelephonyManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import java.io.IOException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject

/** One finished time on guard, with what it cost. */
data class GuardRun(val from: Long, val to: Long, val ended: String, val batteryFrom: Int, val batteryTo: Int, val charged: Boolean, val alarms: Int)

/** A guard that is on now, as far as it was written down. */
data class GuardNow(val since: Long, val aliveAt: Long, val battery: Int, val charged: Boolean, val alarms: Int)

data class Trusted(val address: String, val name: String)

/** What the owner chose and what was noticed last. It stays in the app's own storage. */
class WatchState(context: Context) {
    private val prefs = context.getSharedPreferences("watch", Context.MODE_PRIVATE)

    private fun json(name: String): JSONObject? = prefs.getString(name, null)?.let(::JSONObject)
    private fun put(name: String, value: JSONObject?) = prefs.edit().putString(name, value?.toString()).apply()

    /** Off until the owner turns it on. */
    var on: Boolean
        get() = prefs.getBoolean("on", false)
        set(value) = prefs.edit().putBoolean("on", value).apply()

    var loud: Boolean
        get() = prefs.getBoolean("loud", true)
        set(value) = prefs.edit().putBoolean("loud", value).apply()

    /** The address never leaves the phone. */
    var trusted: Trusted?
        get() = json("trusted")?.let { Trusted(it.getString("address"), it.getString("name")) }
        set(value) = put("trusted", value?.let { JSONObject().put("address", it.address).put("name", it.name) })

    var signals: Signals
        get() = json("signals")?.let(Signals::of) ?: Signals()
        set(value) = put("signals", value.toJson())

    fun change(block: (Signals) -> Signals) = synchronized(LOCK) { signals = block(signals) }

    var guard: GuardNow?
        get() = json("guard")?.run { GuardNow(getLong("since"), getLong("aliveAt"), getInt("battery"), getBoolean("charged"), getInt("alarms")) }
        set(value) = put(
            "guard",
            value?.run { JSONObject().put("since", since).put("aliveAt", aliveAt).put("battery", battery).put("charged", charged).put("alarms", alarms) },
        )

    var last: GuardRun?
        get() = json("last")?.run {
            GuardRun(getLong("from"), getLong("to"), getString("ended"), getInt("batteryFrom"), getInt("batteryTo"), getBoolean("charged"), getInt("alarms"))
        }
        set(value) = put(
            "last",
            value?.run {
                JSONObject().put("from", from).put("to", to).put("ended", ended).put("batteryFrom", batteryFrom)
                    .put("batteryTo", batteryTo).put("charged", charged).put("alarms", alarms)
            },
        )

    /** When Android or battery saving stopped the guard without being asked. */
    var stopped: Pair<Long, Long>?
        get() = json("stopped")?.run { getLong("from") to getLong("to") }
        set(value) = put("stopped", value?.let { JSONObject().put("from", it.first).put("to", it.second) })

    /** How many values each sensor delivered in the last test. */
    var tested: Pair<Long, Map<String, Int>>?
        get() = json("tested")?.run { getLong("at") to getJSONObject("counts").let { c -> c.keys().asSequence().associateWith(c::getInt) } }
        set(value) = put("tested", value?.let { JSONObject().put("at", it.first).put("counts", JSONObject(it.second)) })

    private var sim: Sim?
        get() = json("sim")?.let(Sim::of)
        set(value) = put("sim", value?.toJson())

    private var simSeen: Pair<Sim, Long>?
        get() = json("simSeen")?.run { Sim.of(getJSONObject("sim")) to getLong("at") }
        set(value) = put("simSeen", value?.let { JSONObject().put("sim", it.first.toJson()).put("at", it.second) })

    /** A change counts once it was seen twice, because a card disappears for a moment when the phone starts. */
    fun lookAtSim(now: Sim, at: Long): Finding? = synchronized(LOCK) {
        val before = sim
        if (!on || before == null) {
            sim = if (on) now else null
            simSeen = null
            return null
        }
        val what = simChange(before, now)
        val seen = simSeen
        if (what == null) {
            simSeen = null
            sim = now.after(before)
        } else if (seen == null || seen.first != now) {
            simSeen = now to at
        } else if (at - seen.second >= SETTLED) {
            sim = now.after(before)
            simSeen = null
            signals = signals.copy(simChangedAt = at)
            return simFinding(what, at)
        }
        null
    }

    fun clear() = prefs.edit().remove("signals").remove("guard").remove("stopped").remove("sim").remove("simSeen").putBoolean("on", false).apply()

    private companion object {
        val LOCK = Any()
        const val SETTLED = 45_000L
    }
}

/** Reads the SIM slots. This needs no permission, because no number is read. */
fun readSim(context: Context): Sim? {
    val phone = context.getSystemService(TelephonyManager::class.java) ?: return null
    if (phone.phoneType == TelephonyManager.PHONE_TYPE_NONE) return null
    val count = if (Build.VERSION.SDK_INT >= 30) phone.activeModemCount else @Suppress("DEPRECATION") phone.phoneCount
    val slots = List(count) {
        when (phone.getSimState(it)) {
            TelephonyManager.SIM_STATE_ABSENT -> false
            TelephonyManager.SIM_STATE_UNKNOWN, TelephonyManager.SIM_STATE_NOT_READY, TelephonyManager.SIM_STATE_CARD_IO_ERROR -> null
            else -> true
        }
    }
    return Sim(slots, phone.simOperator?.takeIf { it.isNotEmpty() && slots.count { s -> s == true } == 1 })
}

/** Bluetooth devices this phone is paired with, or null without permission or Bluetooth. */
@SuppressLint("MissingPermission")
fun pairedDevices(context: Context): List<Trusted>? {
    if (!mayUseBluetooth(context)) return null
    val adapter = context.getSystemService(BluetoothManager::class.java)?.adapter ?: return null
    return adapter.bondedDevices.orEmpty().map { Trusted(it.address, it.name ?: it.address) }.sortedBy { it.name.lowercase() }
}

fun mayUseBluetooth(context: Context) =
    Build.VERSION.SDK_INT < 31 || context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED

/** Listens to each motion sensor for a moment. Being listed does not mean that a sensor works. */
fun testSensors(context: Context, ms: Long = 3_000): Map<String, Int> {
    val sensors = context.getSystemService(SensorManager::class.java)
    val thread = HandlerThread("sensor-test").apply { start() }
    val counts = java.util.concurrent.ConcurrentHashMap<String, Int>()
    val listeners = MOTION.mapNotNull { (name, type) ->
        val sensor = sensors.getDefaultSensor(type) ?: return@mapNotNull null
        counts[name] = 0
        object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                counts.merge(name, 1, Int::plus)
            }
            override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) = Unit
        }.also { sensors.registerListener(it, sensor, SensorManager.SENSOR_DELAY_NORMAL, Handler(thread.looper)) }
    }
    try {
        Thread.sleep(ms)
    } finally {
        listeners.forEach(sensors::unregisterListener)
        thread.quitSafely()
    }
    return MOTION.keys.mapNotNull { name -> counts[name]?.let { name to it } }.toMap()
}

/** The sensor that notices turning on a table. The gyroscope is better, because metal does not disturb it. */
fun turningSensor(sensors: SensorManager): Sensor? = sensors.getDefaultSensor(Sensor.TYPE_GYROSCOPE) ?: sensors.getDefaultSensor(Sensor.TYPE_MAGNETIC_FIELD)

/** What the screen shows of the running service. */
data class Live(val running: Boolean = false, val phase: Phase = Phase.OFF, val blind: Boolean = false)

/**
 * Notices when the phone is unlocked, carried away or unplugged, and guards it on request.
 *
 * Android gives sensors only to a service that shows a permanent notification, which also means that it
 * can never run in secret. Between two events it does nothing. Only the guard keeps the phone awake.
 */
class WatchService : Service() {
    private lateinit var state: WatchState
    private lateinit var thread: HandlerThread
    private lateinit var handler: Handler
    private lateinit var sensors: SensorManager
    private lateinit var wake: PowerManager.WakeLock
    private lateinit var siren: Siren
    private val steps = GuardSteps()
    private var covered: Boolean? = null
    private var charged = false
    private var shown: Pair<Phase, Boolean>? = null

    private val locked get() = getSystemService(KeyguardManager::class.java).isDeviceLocked
    private val battery get() = getSystemService(BatteryManager::class.java).getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        state = WatchState(this)
        sensors = getSystemService(SensorManager::class.java)
        wake = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "sentinelx:guard").apply { setReferenceCounted(false) }
        siren = Siren(this)
        thread = HandlerThread("watch").apply { start() }
        handler = Handler(thread.looper)
        // Android ends the app if this comes late.
        ServiceCompat.startForeground(this, NOTE, notification(Phase.OFF, false), if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE else 0)
        handler.post(::begin)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            GUARD -> handler.post { guard(battery, System.currentTimeMillis()) }
            CANCEL -> handler.post { if (steps.phase != Phase.OFF) finish("stopped in the app") }
        }
        return START_STICKY
    }

    private fun begin() {
        listen()
        live.value = Live(running = true)
        val before = state.guard
        if (before != null) resume(before)
        state.change { it.copy(lockSet = getSystemService(KeyguardManager::class.java).isDeviceSecure) }
        sensors.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION)?.let { sensors.requestTriggerSensor(carried, it) }
        findNearby()
    }

    /** The guard was on when this service disappeared. */
    private fun resume(before: GuardNow) {
        val now = System.currentTimeMillis()
        if (now - SystemClock.elapsedRealtime() > before.aliveAt) {
            // Android starts apps after the first unlock, so the owner is here already.
            state.guard = null
            state.last = GuardRun(before.since, before.aliveAt, "the phone was off or restarted", before.battery, before.battery, before.charged, before.alarms)
            record(restartFinding(before.since, before.aliveAt))
        } else {
            state.stopped = before.aliveAt to now
            guard(before.battery, before.since)
        }
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        runCatching { unregisterReceiver(events) }
        sensors.unregisterListener(motion)
        sensors.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION)?.let { sensors.cancelTriggerSensor(carried, it) }
        siren.stop()
        if (wake.isHeld) wake.release()
        thread.quitSafely()
        live.value = Live()
        super.onDestroy()
    }

    // --- Noticing --------------------------------------------------------------------------

    private fun listen() {
        val filter = IntentFilter().apply {
            listOf(
                Intent.ACTION_USER_PRESENT, Intent.ACTION_SCREEN_ON, Intent.ACTION_POWER_CONNECTED, Intent.ACTION_POWER_DISCONNECTED, SIM_CHANGED,
                BluetoothDevice.ACTION_ACL_CONNECTED, BluetoothDevice.ACTION_ACL_DISCONNECTED,
            ).forEach(::addAction)
        }
        // Only Android itself can send any of these.
        ContextCompat.registerReceiver(this, events, filter, null, handler, ContextCompat.RECEIVER_EXPORTED)
    }

    private val events = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            val now = System.currentTimeMillis()
            when (intent.action) {
                Intent.ACTION_USER_PRESENT -> {
                    val secure = getSystemService(KeyguardManager::class.java).isDeviceSecure
                    if (!locked) state.change { it.unlocked(now).copy(lockSet = secure) }
                    if (steps.phase != Phase.OFF) tick()
                }
                Intent.ACTION_SCREEN_ON -> state.change { it.woken(locked) }
                Intent.ACTION_POWER_CONNECTED -> charged = true
                Intent.ACTION_POWER_DISCONNECTED -> {
                    state.change { it.unplugged(now, locked) }
                    steps.unplugged(SystemClock.elapsedRealtime())
                    show()
                }
                SIM_CHANGED -> listOf(5_000L, 60_000L).forEach { handler.postDelayed(::lookAtSim, it) }
                BluetoothDevice.ACTION_ACL_CONNECTED -> near(intent, true, now)
                BluetoothDevice.ACTION_ACL_DISCONNECTED -> near(intent, false, now)
            }
        }
    }

    private fun near(intent: Intent, connected: Boolean, now: Long) {
        @Suppress("DEPRECATION") // The replacement fails on some Android 13 phones.
        val device = intent.getParcelableExtra<BluetoothDevice>(BluetoothDevice.EXTRA_DEVICE)
        if (device != null && device.address == state.trusted?.address) state.change { it.near(connected, now) }
    }

    /** Android tells about connections as they change. One that already exists can only be seen for low energy devices. */
    @SuppressLint("MissingPermission")
    private fun findNearby() {
        val trusted = state.trusted ?: return
        if (!mayUseBluetooth(this)) return
        val found = runCatching {
            getSystemService(BluetoothManager::class.java).getConnectedDevices(BluetoothProfile.GATT).any { it.address == trusted.address }
        }.getOrDefault(false)
        if (found) state.change { it.near(true, System.currentTimeMillis()) }
    }

    private val carried = object : TriggerEventListener() {
        override fun onTrigger(event: TriggerEvent?) {
            handler.post {
                state.change { it.carried(System.currentTimeMillis(), locked) }
                // It reports once and must then be asked again.
                sensors.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION)?.let { sensors.requestTriggerSensor(this, it) }
            }
        }
    }

    private fun lookAtSim() {
        readSim(this)?.let { state.lookAtSim(it, System.currentTimeMillis()) }?.let(::record)
    }

    // --- Guarding --------------------------------------------------------------------------

    private val motion = object : SensorEventListener {
        override fun onSensorChanged(event: SensorEvent) {
            if (event.sensor.type == Sensor.TYPE_PROXIMITY) {
                covered = event.values[0] < minOf(event.sensor.maximumRange, 5f)
                return
            }
            val before = steps.phase
            val value = Force(event.values[0], event.values[1], event.values[2])
            val at = SystemClock.elapsedRealtime()
            when (event.sensor.type) {
                Sensor.TYPE_GYROSCOPE -> steps.spun(at, value)
                Sensor.TYPE_MAGNETIC_FIELD -> steps.points(at, value)
                else -> steps.moved(at, value, covered, locked)
            }
            if (steps.phase != before) show()
        }
        override fun onAccuracyChanged(sensor: Sensor, accuracy: Int) = Unit
    }

    private fun guard(battery: Int, since: Long) {
        val accelerometer = sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        // Without a screen lock nothing could tell the owner from anybody else.
        if (steps.phase != Phase.OFF || accelerometer == null || !getSystemService(KeyguardManager::class.java).isDeviceSecure) return
        val now = System.currentTimeMillis()
        val old = state.guard
        if (old == null) state.stopped = null
        charged = getSystemService(BatteryManager::class.java).isCharging
        steps.start(SystemClock.elapsedRealtime())
        state.guard = GuardNow(since, now, battery, charged || old?.charged == true, old?.alarms ?: 0)
        wake.acquire(AWAKE)
        covered = null
        sensors.registerListener(motion, accelerometer, SensorManager.SENSOR_DELAY_NORMAL, handler)
        sensors.getDefaultSensor(Sensor.TYPE_PROXIMITY)?.let { sensors.registerListener(motion, it, SensorManager.SENSOR_DELAY_NORMAL, handler) }
        turningSensor(sensors)?.let { sensors.registerListener(motion, it, SensorManager.SENSOR_DELAY_NORMAL, handler) }
        show()
        handler.removeCallbacks(beat)
        handler.postDelayed(beat, 1_000)
    }

    /** Once a second while guarding. The phone is awake then anyway. */
    private val beat = object : Runnable {
        override fun run() {
            if (steps.phase != Phase.OFF) tick()
            if (steps.phase != Phase.OFF) handler.postDelayed(this, 1_000)
        }
    }

    private fun tick() {
        val call = getSystemService(AudioManager::class.java).mode != AudioManager.MODE_NORMAL
        val before = steps.alarms
        if (steps.tick(SystemClock.elapsedRealtime(), locked, call)) return finish("unlocked")
        val now = System.currentTimeMillis()
        val guard = state.guard ?: return
        if (steps.alarms > before) {
            val alarms = guard.alarms + 1
            state.guard = guard.copy(aliveAt = now, alarms = alarms)
            show()
            record(movedFinding(guard.since, steps.cause!!, alarms))
        } else if (now - guard.aliveAt >= 60_000) {
            state.guard = guard.copy(aliveAt = now, charged = guard.charged || charged)
            wake.acquire(AWAKE)
        }
        show()
    }

    private fun finish(how: String) {
        steps.stop()
        sensors.unregisterListener(motion)
        siren.stop()
        state.guard?.let {
            state.last = GuardRun(it.since, System.currentTimeMillis(), how, it.battery, battery, it.charged || charged, it.alarms)
        }
        state.guard = null
        if (wake.isHeld) wake.release()
        show()
    }

    private fun record(finding: Finding) {
        val app = applicationContext
        // During the alarm its own notification is on the screen. Anything else is announced at once.
        Thread { tell(app, listOf(finding), quiet = finding.rule == "theft.moved") }.start()
    }

    // --- Showing ---------------------------------------------------------------------------

    private fun show() {
        val now = steps.phase to steps.blind
        if (now == shown) return
        val before = shown?.first
        shown = now
        live.value = Live(true, now.first, now.second)
        if (now.first != before) {
            siren.stop()
            if (now.first == Phase.WARNING) siren.warn()
            if (now.first == Phase.ALARM) siren.sound(state.loud)
        }
        getSystemService(NotificationManager::class.java).notify(NOTE, notification(now.first, now.second))
    }

    private fun notification(phase: Phase, blind: Boolean) = Channels.ensure(this).let {
        val urgent = phase == Phase.WARNING || phase == Phase.ALARM
        val (title, text) = when {
            urgent -> "Unlock this phone" to if (phase == Phase.ALARM) "It was moved while it was guarded. Unlocking stops the alarm." else "The alarm starts in a few seconds."
            blind -> "The guard is not working" to "The motion sensor stopped answering while the screen is off."
            phase == Phase.GUARDING -> "Guarding this phone" to "An alarm sounds if it is moved. Unlock it to stop guarding."
            phase == Phase.WAITING -> "The guard starts soon" to "Lock the phone and put it down. It starts after 10 seconds of lying still."
            else -> "Watching over this phone" to "Notices unlocking, being carried away, and SIM changes. Turn it off in the app under Guard."
        }
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        NotificationCompat.Builder(this, if (urgent) Channels.ALARM else Channels.WATCH)
            .setSmallIcon(R.drawable.ic_shield).setContentTitle(title).setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text)).setContentIntent(open).setOngoing(true).setShowWhen(false)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC).setOnlyAlertOnce(true)
            .setPriority(if (urgent) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_LOW)
            .setCategory(if (urgent) NotificationCompat.CATEGORY_ALARM else NotificationCompat.CATEGORY_SERVICE).build()
    }

    companion object {
        private const val NOTE = 2
        private const val GUARD = "guard"
        private const val CANCEL = "cancel"
        private const val AWAKE = 5 * 60_000L

        /** Sent by Android since its first versions, but without a public name. */
        private const val SIM_CHANGED = "android.intent.action.SIM_STATE_CHANGED"

        private val live = MutableStateFlow(Live())
        val now = live.asStateFlow()

        private fun send(context: Context, action: String?) =
            ContextCompat.startForegroundService(context, Intent(context, WatchService::class.java).setAction(action))

        fun turnOn(context: Context) {
            val secure = context.getSystemService(KeyguardManager::class.java).isDeviceSecure
            WatchState(context).run {
                on = true
                change { it.unlocked(System.currentTimeMillis()).copy(lockSet = secure) }
                readSim(context)?.let { lookAtSim(it, System.currentTimeMillis()) }
            }
            send(context, null)
        }

        fun turnOff(context: Context) {
            WatchState(context).clear()
            context.stopService(Intent(context, WatchService::class.java))
        }

        fun guard(context: Context) = send(context, GUARD)

        fun cancel(context: Context) = send(context, CANCEL)

        /** Brings it back after a restart, an update or an eager battery saver. False if Android refuses. */
        fun ensure(context: Context): Boolean {
            if (!WatchState(context).on || live.value.running) return true
            return try {
                send(context, null)
                true
            } catch (_: IllegalStateException) {
                // Android 12 and later allow this only from the screen or right after a restart.
                false
            }
        }
    }
}

/** Written down first, then told to the laptop if it is near. Away from home it waits. Blocking. */
fun tell(app: Context, findings: List<Finding>, quiet: Boolean = false) {
    if (findings.isEmpty()) return
    val history = History.of(app)
    findings.forEach { history.found(it, System.currentTimeMillis(), quiet) }
    Guard.announce(history, Alerts(app)::show)
    val reporter = Reporter(app)
    if (reporter.state.enrollment != null && !reporter.state.revoked) {
        try {
            reporter.report()
        } catch (_: IOException) {
            // The next check tries again.
        }
    }
}

internal object Channels {
    const val WATCH = "watch"
    const val ALARM = "alarm"

    fun ensure(context: Context) = context.getSystemService(NotificationManager::class.java).createNotificationChannels(
        listOf(
            NotificationChannel(WATCH, "Watching and guarding", NotificationManager.IMPORTANCE_LOW),
            // The app makes the sound itself, so that it stops when the phone is unlocked.
            NotificationChannel(ALARM, "Guard alarm", NotificationManager.IMPORTANCE_HIGH).apply { setSound(null, null) },
        ),
    )
}

/** After a restart, and after an update of the app. */
class StartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) {
            WatchService.ensure(context)
            LookoutService.ensure(context, visible = false)
            NamesService.ensure(context)
        }
    }
}

/** The alarm. It uses the phone's own alarm sound, at full volume, and puts the volume back afterwards. */
class Siren(private val context: Context) {
    private val audio = context.getSystemService(AudioManager::class.java)
    @Suppress("DEPRECATION") // The replacement needs Android 12.
    private val vibrator = context.getSystemService(Vibrator::class.java)
    private val attributes = AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_ALARM).setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION).build()
    private var player: MediaPlayer? = null
    private var tone: ToneGenerator? = null
    private var volume: Int? = null

    @Suppress("DEPRECATION") // The replacement needs Android 13.
    private fun shake(pattern: LongArray) = vibrator?.vibrate(VibrationEffect.createWaveform(pattern, 0), attributes)

    fun warn() {
        shake(longArrayOf(0, 200, 800))
    }

    fun sound(loud: Boolean) {
        shake(longArrayOf(0, 800, 200))
        if (!loud) return
        volume = audio.getStreamVolume(AudioManager.STREAM_ALARM)
        // Refused in some "do not disturb" modes. The alarm then has the volume of the alarm clock.
        runCatching { audio.setStreamVolume(AudioManager.STREAM_ALARM, audio.getStreamMaxVolume(AudioManager.STREAM_ALARM), 0) }
        player = runCatching {
            MediaPlayer().apply {
                setAudioAttributes(attributes)
                setDataSource(context, RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM))
                isLooping = true
                prepare()
                start()
            }
        }.getOrNull()
        // No alarm sound is set on some phones.
        if (player == null) tone = runCatching { ToneGenerator(AudioManager.STREAM_ALARM, 100).apply { startTone(ToneGenerator.TONE_CDMA_EMERGENCY_RINGBACK) } }.getOrNull()
    }

    fun stop() {
        vibrator?.cancel()
        player?.run { runCatching { stop() }; release() }
        player = null
        tone?.release()
        tone = null
        volume?.let { runCatching { audio.setStreamVolume(AudioManager.STREAM_ALARM, it, 0) } }
        volume = null
    }
}
