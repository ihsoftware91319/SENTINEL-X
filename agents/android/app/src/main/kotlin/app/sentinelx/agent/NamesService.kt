package app.sentinelx.agent

import android.app.NotificationManager
import android.app.PendingIntent
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.Process
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONException
import org.json.JSONObject

/** Whether the owner wants it, and why it ended when they did not end it. The list itself is a file that leaves with it. */
class NamesState(private val context: Context) {
    private val prefs = context.getSharedPreferences("names", Context.MODE_PRIVATE)
    private val file = File(context.noBackupFilesDir, "names.json")

    var on: Boolean
        get() = prefs.getBoolean("on", false)
        set(value) = prefs.edit().putBoolean("on", value).apply()

    var ended: Long
        get() = prefs.getLong("ended", 0)
        set(value) = prefs.edit().putLong("ended", value).apply()

    fun read(): NameBook = try {
        if (file.exists()) NameBook.of(JSONObject(file.readText())) else NameBook()
    } catch (_: JSONException) {
        NameBook()
    } catch (_: IOException) {
        NameBook()
    }

    fun write(book: NameBook) {
        val fresh = File(file.path + ".new")
        fresh.writeText(book.toJson().toString())
        fresh.renameTo(file)
    }
}

data class NamesLive(val running: Boolean = false, val book: NameBook = NameBook(), /** The network asks a fixed server under encryption, past this app. */ val hidden: Boolean = false)

/**
 * Notes which names this phone asks for, and refuses those that the owner blocked.
 *
 * Android calls this a VPN, but nothing goes to another computer: only the questions for names pass through this app, and they go
 * on to the same server that the phone would have asked. All other traffic does not touch it.
 */
class NamesService : VpnService() {
    private var tunnel: ParcelFileDescriptor? = null
    private var out: FileOutputStream? = null
    private var reader: Thread? = null
    private var bell: ParcelFileDescriptor? = null
    private var savedAt = 0L
    private lateinit var state: NamesState
    private lateinit var links: ConnectivityManager
    private val networks = ConcurrentHashMap<Network, LinkProperties>()

    // Questions beyond this wait nowhere: the app that asked tries again by itself.
    private val workers = ThreadPoolExecutor(2, 16, 10, TimeUnit.SECONDS, ArrayBlockingQueue(64), ThreadPoolExecutor.DiscardOldestPolicy())

    private val watcher = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, now: LinkProperties) {
            networks[network] = now
            look()
        }
        override fun onLost(network: Network) {
            networks -= network
            look()
        }
        private fun look() = live.update { it.copy(hidden = real()?.second?.privateDnsServerName != null) }
    }

    /** The network that carries the phone's traffic. Android 10 calls the tunnel the usual one, even for the app that is left out of it. */
    private fun real(): Pair<Network, LinkProperties>? = networks.entries.minByOrNull { (network, _) ->
        val can = links.getNetworkCapabilities(network)
        when {
            can == null -> 9
            can.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 0
            can.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 1
            else -> 2
            // A Wi-Fi that leads nowhere is not used while the SIM has a connection.
        } + if (can?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true) 0 else 5
    }?.toPair()

    override fun onCreate() {
        super.onCreate()
        state = NamesState(this)
        links = getSystemService(ConnectivityManager::class.java)
        // Every network with internet that is not a VPN.
        links.registerNetworkCallback(NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build(), watcher)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // Android holds on to this service for as long as the tunnel is open, so the same one can be started, ended and started again.
        ServiceCompat.startForeground(this, NOTE, notification(), if (Build.VERSION.SDK_INT >= 34) ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED else 0)
        if (!state.on) end() else if (tunnel == null && !open()) lost()
        return START_STICKY
    }

    private fun open(): Boolean {
        val made = Builder().setSession("SENTINEL X, on this phone").setMtu(MTU).addAddress(HERE, 32)
            // Only this one address leads into the tunnel. The rest of the traffic goes its usual way, with IPv6 too.
            .addDnsServer(SERVER).addRoute(SERVER, 32).allowFamily(OsConstants.AF_INET).allowFamily(OsConstants.AF_INET6)
            .addDisallowedApplication(packageName).apply { if (Build.VERSION.SDK_INT >= 29) setMetered(false) }
            .establish() ?: return false
        tunnel = made
        out = FileOutputStream(made.fileDescriptor)
        val book = state.read().tidy(System.currentTimeMillis())
        live.update { NamesLive(true, book, it.hidden) }
        val (heard, rung) = ParcelFileDescriptor.createPipe()
        bell = rung
        reader = Thread({ heard.use { listen(made, it) } }, "names").apply { start() }
        return true
    }

    /** Until the other end of [stop] closes. Closing the tunnel alone would leave this waiting, and the tunnel open with it. */
    private fun listen(made: ParcelFileDescriptor, stop: ParcelFileDescriptor) {
        val from = FileInputStream(made.fileDescriptor)
        val buffer = ByteArray(MTU)
        val waiting = arrayOf(made, stop).map { StructPollfd().apply { fd = it.fileDescriptor; events = OsConstants.POLLIN.toShort() } }.toTypedArray()
        try {
            while (true) {
                try {
                    Os.poll(waiting, -1)
                } catch (e: ErrnoException) {
                    if (e.errno == OsConstants.EINTR) continue
                    return
                }
                // Anything but a packet means that Android has taken the tunnel away.
                if (waiting[1].revents.toInt() != 0 || waiting[0].revents.toInt() != OsConstants.POLLIN) return
                val size = from.read(buffer)
                if (size > 0) Question.read(buffer, size)?.let(::take)
            }
        } catch (_: IOException) {
            // Taken away in the middle of reading.
        }
    }

    private fun take(question: Question) {
        val refused = live.value.book.isBlocked(question.name)
        val now = System.currentTimeMillis()
        change { it.heard(question.name, now, refused) }
        if (now - savedAt > 60_000) {
            savedAt = now
            state.write(live.value.book)
        }
        if (refused) send(question, question.refusal()) else workers.execute { ask(question)?.let { send(question, it) } }
    }

    private fun ask(question: Question): ByteArray? {
        val (network, properties) = real() ?: return null
        for (server in properties.dnsServers.take(3)) {
            try {
                DatagramSocket().use { socket ->
                    network.bindSocket(socket)
                    socket.connect(server, 53)
                    socket.send(DatagramPacket(question.body, question.body.size))
                    val until = System.nanoTime() + PATIENCE * 1_000_000
                    val buffer = ByteArray(MTU - 28)
                    while (true) {
                        val left = (until - System.nanoTime()) / 1_000_000
                        if (left <= 0) break
                        socket.soTimeout = left.toInt()
                        val answer = DatagramPacket(buffer, buffer.size).also(socket::receive)
                        buffer.copyOf(answer.length).takeIf(question::fits)?.let { return it }
                    }
                }
            } catch (_: IOException) {
                // The next server, if there is one.
            }
        }
        return null
    }

    private fun send(question: Question, answer: ByteArray) {
        try {
            synchronized(this) { out?.write(question.reply(answer)) }
        } catch (_: IOException) {
            // Closed meanwhile.
        }
    }

    /** Another VPN took over, or the owner switched it off in the settings of Android. */
    override fun onRevoke() = lost()

    private fun lost() {
        state.on = false
        state.ended = System.currentTimeMillis()
        end()
    }

    private fun end() {
        close()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Gives the phone its usual way of asking back. */
    private fun close() {
        val open = tunnel ?: return
        tunnel = null
        bell?.close()
        reader?.join(1_000)
        synchronized(this) { out = null }
        open.close()
        state.write(live.value.book)
        live.update { NamesLive(book = it.book) }
    }

    override fun onDestroy() {
        close()
        links.unregisterNetworkCallback(watcher)
        workers.shutdownNow()
        super.onDestroy()
    }

    private fun notification() = Channels.ensure(this).let {
        val text = "Notes which names your apps look up. The list stays on this phone. Turn it off in the app."
        NotificationCompat.Builder(this, Channels.WATCH).setSmallIcon(R.drawable.ic_shield).setContentTitle("Watching the phone's own network").setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text)).setOngoing(true).setShowWhen(false).setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)).build()
    }

    companion object {
        private const val NOTE = 6
        private const val MTU = 8_192
        private const val HERE = "10.111.222.1"
        private const val SERVER = "10.111.222.2"
        private const val PATIENCE = 3_000L

        private val live = MutableStateFlow(NamesLive())
        val now = live.asStateFlow()

        private fun change(block: (NameBook) -> NameBook) = live.update { it.copy(book = block(it.book)) }

        /** What is stored, for the screen before the service runs. Blocking. */
        fun load(context: Context) { if (!live.value.running) live.value = NamesLive(book = NamesState(context).read().tidy(System.currentTimeMillis())) }

        fun block(context: Context, name: String, wanted: Boolean) {
            change { it.copy(blocked = if (wanted) it.blocked + name else it.blocked - name) }
            NamesState(context).write(live.value.book)
        }

        /** Only after Android's own question was answered with yes. */
        fun turnOn(context: Context) {
            NamesState(context).run { on = true; ended = 0 }
            ContextCompat.startForegroundService(context, Intent(context, NamesService::class.java))
        }

        fun turnOff(context: Context) {
            NamesState(context).on = false
            // Stopping it from outside does nothing while the tunnel is open. It has to close that itself.
            if (live.value.running) context.startService(Intent(context, NamesService::class.java))
        }

        fun forget(context: Context) {
            change { it.copy(asked = emptyMap()) }
            NamesState(context).write(live.value.book)
        }

        fun ensure(context: Context) {
            val state = NamesState(context)
            if (!state.on || live.value.running) return
            if (prepare(context) != null) {
                state.on = false
                state.ended = System.currentTimeMillis()
                return
            }
            try {
                ContextCompat.startForegroundService(context, Intent(context, NamesService::class.java))
            } catch (_: IllegalStateException) {
                // Android 12 and later allow this only from the screen or right after a restart.
            }
        }
    }
}

// --- Data used ------------------------------------------------------------------------------

data class Used(val app: String, val received: Long, val sent: Long)

@Suppress("DEPRECATION") // The replacement needs Android 10.
fun mayReadUsage(context: Context): Boolean =
    context.getSystemService(android.app.AppOpsManager::class.java)
        .checkOpNoThrow(android.app.AppOpsManager.OPSTR_GET_USAGE_STATS, Process.myUid(), context.packageName) == android.app.AppOpsManager.MODE_ALLOWED

/** How much each app sent and received since [from], as Android counted it. Null when it does not say. Blocking. */
fun dataUsed(context: Context, from: Long, to: Long): List<Used>? {
    if (!mayReadUsage(context)) return null
    val stats = context.getSystemService(NetworkStatsManager::class.java) ?: return null
    val sums = HashMap<Int, LongArray>()
    var read = false
    @Suppress("DEPRECATION")
    for (type in listOf(ConnectivityManager.TYPE_WIFI, ConnectivityManager.TYPE_MOBILE)) {
        try {
            stats.querySummary(type, null, from, to)?.use { rows ->
                read = true
                val row = NetworkStats.Bucket()
                while (rows.hasNextBucket()) {
                    rows.getNextBucket(row)
                    sums.getOrPut(row.uid) { LongArray(2) }.let { it[0] += row.rxBytes; it[1] += row.txBytes }
                }
            }
        } catch (_: SecurityException) {
            // Some phones keep the numbers of the SIM to themselves.
        } catch (_: IllegalStateException) {
        }
    }
    if (!read) return null
    val packages = context.packageManager
    return sums.map { (uid, sum) ->
        val app = when (uid) {
            NetworkStats.Bucket.UID_REMOVED -> "Removed apps"
            NetworkStats.Bucket.UID_TETHERING -> "Shared with other devices"
            else -> packages.getPackagesForUid(uid)?.let { appName(context, it.min()) } ?: "Android itself"
        }
        Used(app, sum[0], sum[1])
    }.groupBy { it.app }.map { (app, all) -> Used(app, all.sumOf { it.received }, all.sumOf { it.sent }) }.filter { it.received + it.sent > 0 }.sortedByDescending { it.received + it.sent }
}

fun appName(context: Context, id: String): String = try {
    context.packageManager.run { getApplicationLabel(getApplicationInfo(id, 0)).toString() }
} catch (_: android.content.pm.PackageManager.NameNotFoundException) {
    if (id.startsWith("android.uid.")) "Android itself" else id
}
