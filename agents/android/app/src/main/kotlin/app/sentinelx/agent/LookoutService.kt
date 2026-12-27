package app.sentinelx.agent

import android.app.AlarmManager
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/** One look, from the radio to the finding. */
class Lookout(private val context: Context, private val scanner: Scanner = Scanner(context)) {
    private val state = LookoutState(context)

    suspend fun look(): List<Finding> {
        val at = System.currentTimeMillis()
        val missing = mutableListOf<String>()
        val senses = scanner.senses()
        val findings = when {
            !senses.allowed -> emptyList<Finding>().also { missing += "The location permission was taken away." }
            !senses.location -> emptyList<Finding>().also { missing += "Location is switched off, so Android hides everything nearby." }
            else -> part(missing) { wifi(at, missing) } + part(missing) { home(at, missing) } + part(missing) { tags(at, senses, missing) }
        }
        // Turned off meanwhile: what was noted is deleted and must not come back.
        if (!state.on) return emptyList()
        state.last = LookInfo(at, missing)
        return findings
    }

    private suspend fun part(missing: MutableList<String>, look: suspend () -> List<Finding>): List<Finding> = try {
        look()
    } catch (e: CancellationException) {
        throw e
    } catch (e: Exception) {
        // A radio that is switched off in the middle fails in its own ways on each phone. The other parts go on.
        missing += "A part of the look failed (${e.javaClass.simpleName})."
        emptyList()
    }

    private fun change(block: (Memory) -> Pair<Memory, List<Finding>>) = if (state.on) state.change(block) else emptyList()

    /** The place, and the Wi-Fi that the phone is on. */
    private suspend fun wifi(at: Long, missing: MutableList<String>): List<Finding> {
        if (!scanner.canHearNetworks()) {
            missing += "Wi-Fi is off, so places cannot be told apart and tags cannot be judged."
            return change { it.copy(here = null, joined = null) to emptyList() }
        }
        scanner.refresh()
        val heard = scanner.beacons(PLACE_MS)
        val net = scanner.net()
        // The own transmitter may have been heard last when the phone joined it.
        val all = scanner.beacons(JOIN_MS)
        val lock = net?.let { n -> all.firstOrNull { it.bssid == n.id } }?.let { lock(it.security) }
        if (net != null && lock == null) missing += "Android did not say how \"${net.name}\" is protected."
        return change { before ->
            val moved = before.arrive(heard.map { it.bssid }, at)
            if (net == null || lock == null) moved.copy(joined = null) to emptyList()
            else moved.joins(net.name, lock, all.any { clean(it.ssid) == net.name && lock(it.security).let { l -> l == Lock.GOOD || l == Lock.WEAK } })
        }
    }

    private suspend fun home(at: Long, missing: MutableList<String>): List<Finding> {
        val net = scanner.net() ?: return emptyList()
        val book = state.memory.home(net.name)
        // On anybody else's network nobody is counted.
        if (!net.mine && book == null) return emptyList()
        val lock = state.memory.joined?.takeIf { it.name == net.name }?.lock
        if (!net.mine && lock != Lock.GOOD) return emptyList()
        if (Build.VERSION.SDK_INT >= 33) {
            missing += "Android 13 and later hide who is on the Wi-Fi, so new devices there cannot be noticed."
            return emptyList()
        }
        val roll = if (net.mine) scanner.roll() else scanner.roll()?.takeIf { state.memory.sameHome(net.name, it.router.mac) } ?: return emptyList()
        if (roll == null) {
            missing += "The devices on \"${net.name}\" could not be counted."
            return emptyList()
        }
        if (!net.mine) scanner.remember(net, true)
        val fresh = state.memory.strangers(net.name, roll.all)
        val described = if (fresh.isEmpty()) emptyMap() else scanner.describe(fresh.map { it.ip })
        // The phone may have changed to another Wi-Fi while it asked.
        if (scanner.net()?.id != net.id) return emptyList()
        return change { it.met(net.name, net.id, roll.router, roll.all, described, at) }
    }

    private suspend fun tags(at: Long, senses: Senses, missing: MutableList<String>): List<Finding> {
        if (!senses.bluetooth) {
            missing += "Bluetooth is off, so tags cannot be heard."
            return emptyList()
        }
        val memory = state.memory
        if (memory.here == null) {
            if (scanner.canHearNetworks()) missing += "Too few Wi-Fi networks were heard to tell this place from others, so tags were not judged."
            return emptyList()
        }
        if (!memory.shouldListen(at)) return emptyList()
        val tags = scanner.tags()
        if (tags == null) {
            missing += "The search for tags did not run."
            return emptyList()
        }
        return change { it.heard(tags, at) }
    }

    private companion object {
        const val PLACE_MS = 60_000L
        const val JOIN_MS = 300_000L
    }
}

data class LookoutLive(val running: Boolean = false, val looking: Boolean = false)

/**
 * Looks about every ten minutes, and when the phone joins a Wi-Fi. Android shows what is near only to an app on the screen or to a
 * service with a permanent notification, so this can never run in secret. Between two looks it does nothing.
 */
class LookoutService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val single = Mutex()
    private val scanner by lazy { Scanner(this) }
    private var joined: String? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        val wifi = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
        getSystemService(ConnectivityManager::class.java).registerNetworkCallback(wifi, arrival)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        try {
            ServiceCompat.startForeground(this, NOTE, notification(), if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION else 0)
        } catch (_: RuntimeException) {
            // Newer versions refuse it when Android itself brings the service back. The app starts it again when it is opened.
            stopSelf()
            return START_NOT_STICKY
        }
        if (!LookoutState(this).on) {
            stopSelf()
            return START_NOT_STICKY
        }
        live.value = live.value.copy(running = true)
        scope.launch { look() }
        return START_STICKY
    }

    private val arrival = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            scope.launch {
                // The name of the network is known a moment after the connection.
                delay(4_000)
                if (scanner.net()?.id != joined) look()
            }
        }
        override fun onLost(network: Network) { joined = null }
    }

    private suspend fun look() = single.withLock {
        joined = scanner.net()?.id
        val wake = getSystemService(PowerManager::class.java).newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "sentinelx:lookout").apply { setReferenceCounted(false) }
        wake.acquire(120_000)
        live.value = LookoutLive(running = true, looking = true)
        try {
            // First, so that a look that Android ends half way is not the last one.
            plan(this)
            tell(applicationContext, Lookout(applicationContext, scanner).look())
        } finally {
            live.value = LookoutLive(running = true)
            if (LookoutState(this).on) getSystemService(NotificationManager::class.java).notify(NOTE, notification())
            wake.release()
        }
    }

    override fun onDestroy() {
        getSystemService(ConnectivityManager::class.java).unregisterNetworkCallback(arrival)
        scope.cancel()
        live.value = LookoutLive()
        super.onDestroy()
    }

    private fun notification() = Channels.ensure(this).let {
        val missing = LookoutState(this).last?.missing.orEmpty()
        val text = missing.firstOrNull() ?: "Tells you about new devices on your Wi-Fi, tags that move with you, and risky Wi-Fi. Turn it off in the app under Around."
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        NotificationCompat.Builder(this, Channels.WATCH).setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(if (missing.isEmpty()) "The lookout is on" else "The lookout cannot see everything").setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text)).setContentIntent(open).setOngoing(true).setShowWhen(false).setOnlyAlertOnce(true)
            .setPriority(NotificationCompat.PRIORITY_LOW).setCategory(NotificationCompat.CATEGORY_SERVICE).build()
    }

    companion object {
        private const val NOTE = 3
        private const val EVERY_MS = 10 * 60_000L
        /** Longer than this without a look deserves a word. */
        const val LATE_MS = 45 * 60_000L

        private val live = MutableStateFlow(LookoutLive())
        val now = live.asStateFlow()

        private fun intent(context: Context) = Intent(context, LookoutService::class.java)
        private fun alarm(context: Context) = PendingIntent.getForegroundService(context, 0, intent(context), PendingIntent.FLAG_IMMUTABLE)

        /** Also wakes a sleeping phone, though Android may move it by some minutes. */
        private fun plan(context: Context) = context.getSystemService(AlarmManager::class.java)
            .setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + EVERY_MS, alarm(context))

        private fun start(context: Context) = try {
            ContextCompat.startForegroundService(context, intent(context))
        } catch (_: IllegalStateException) {
            // Android 12 and later allow it only from the screen.
        }

        fun turnOn(context: Context) {
            LookoutState(context).on = true
            start(context)
        }

        fun turnOff(context: Context) {
            LookoutState(context).clear()
            context.getSystemService(AlarmManager::class.java).cancel(alarm(context))
            context.stopService(intent(context))
        }

        /** Another look now, if it is on. */
        fun look(context: Context) {
            if (LookoutState(context).on) start(context)
        }

        /** Brings it back. From Android 11 on, one that is started out of sight would see nothing, so it waits for the app to be opened. */
        fun ensure(context: Context, visible: Boolean) {
            if (live.value.running || !LookoutState(context).on || !visible && Build.VERSION.SDK_INT >= 30) return
            start(context)
        }
    }
}
