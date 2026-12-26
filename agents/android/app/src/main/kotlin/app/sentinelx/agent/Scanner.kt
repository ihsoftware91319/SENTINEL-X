package app.sentinelx.agent

import android.Manifest
import android.annotation.SuppressLint
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import androidx.core.content.IntentCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.net.Inet4Address
import java.net.NetworkInterface
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/** The Wi-Fi that the phone is on. [id] is the transmitter, so another network with the same name is not taken for the owner's. */
data class HomeNet(val name: String, val id: String, val mine: Boolean)

/** What stands in the way of a scan, as the owner can change it. */
data class Senses(val allowed: Boolean = false, val location: Boolean = false, val wifi: Boolean = false, val bluetooth: Boolean = false)

/** The search for one tag, by its signal. */
data class Search(val thing: Thing, val signal: Int? = null, val best: Int? = null, val heardAt: Long = 0)

data class AroundView(
    val senses: Senses = Senses(),
    val scanning: Boolean = false,
    /** Which of the three ways of looking have finished in this scan. */
    val done: Set<Via> = emptySet(),
    val things: List<Thing> = emptyList(),
    /** When the last scan ended, or 0. */
    val at: Long = 0,
    val net: HomeNet? = null,
    val notes: List<String> = emptyList(),
    val search: Search? = null,
)

/** Everything it finds is kept in memory only. Nothing is written down, sent to the laptop or compared with an earlier scan. */
class AroundModel(app: Application) : AndroidViewModel(app) {
    private val scanner = Scanner(app)
    private val state = MutableStateFlow(AroundView())
    val view = state.asStateFlow()
    private var search: Job? = null

    /** Called each time the app comes to the front. A scan that is still fresh is not repeated, unless something was turned on. */
    fun opened() {
        val before = state.value
        val senses = scanner.senses()
        state.update { it.copy(senses = senses) }
        if (!before.scanning && (senses != before.senses || System.currentTimeMillis() - before.at > FRESH_MS)) scan()
    }

    fun scan() {
        val senses = scanner.senses()
        if (state.value.scanning) return
        if (!senses.allowed) return state.update { it.copy(senses = senses) }
        stopSearch()
        state.update { it.copy(senses = senses, scanning = true, done = emptySet(), things = emptyList(), notes = emptyList(), net = scanner.net()) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                coroutineScope {
                    launch { step(Via.WIFI) { scanner.wifi(::show) } }
                    launch { step(Via.BLUETOOTH) { scanner.bluetooth(::show) } }
                    if (state.value.net?.mine == true) launch { step(Via.HOME) { scanner.home(::show) } }
                }
            } finally {
                // The phone may have joined its Wi-Fi only during the scan.
                state.update { it.copy(scanning = false, at = System.currentTimeMillis(), net = it.net ?: scanner.net()) }
            }
        }
    }

    private suspend fun step(via: Via, look: suspend () -> String?) {
        val note = try {
            look()
        } catch (_: SecurityException) {
            "Android did not allow a part of the scan (${via.name.lowercase()})."
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            // A radio that is switched off in the middle fails in its own ways on each phone. The other parts go on.
            "A part of the scan failed (${via.name.lowercase()}, ${e.javaClass.simpleName})."
        }
        state.update { it.copy(done = it.done + via, notes = it.notes + listOfNotNull(note)) }
    }

    private fun show(found: List<Thing>) = state.update { now -> now.copy(things = (now.things.associateBy { it.id } + found.associateBy { it.id }).values.toList()) }

    /** The owner says whether this Wi-Fi is theirs. Only then are its devices asked who they are. */
    fun own(mine: Boolean) {
        val net = state.value.net ?: return
        scanner.remember(net, mine)
        state.update { now -> now.copy(net = net.copy(mine = mine), things = if (mine) now.things else now.things.filter { it.via != Via.HOME }) }
        if (!mine || state.value.scanning) return
        state.update { it.copy(scanning = true, done = it.done - Via.HOME) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                step(Via.HOME) { scanner.home(::show) }
            } finally {
                state.update { it.copy(scanning = false, at = System.currentTimeMillis()) }
            }
        }
    }

    fun search(thing: Thing) {
        if (!thing.findable) return
        search?.cancel()
        state.update { it.copy(search = Search(thing)) }
        search = viewModelScope.launch(Dispatchers.IO) {
            try {
                withTimeoutOrNull(SEARCH_MS) {
                    scanner.follow(thing.id.removePrefix("bt:")) { dbm ->
                        state.update { now ->
                            val s = now.search ?: return@update now
                            val signal = s.signal?.let { (it * 3 + dbm) / 4 } ?: dbm
                            now.copy(search = s.copy(signal = signal, best = maxOf(signal, s.best ?: signal), heardAt = System.currentTimeMillis()))
                        }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // The permission was taken back or Bluetooth switched off meanwhile. The search just ends.
            }
            if (isActive) state.update { it.copy(search = null) }
        }
    }

    fun stopSearch() {
        search?.cancel()
        state.update { it.copy(search = null) }
    }

    private companion object {
        const val FRESH_MS = 30_000L
        const val SEARCH_MS = 180_000L
    }
}

/** The parts that need Android. Each one returns a note when it could not look properly, because an empty list must not look like safety. */
@SuppressLint("MissingPermission") // The model scans only when senses().allowed, and handles the exception if that changes meanwhile.
class Scanner(private val context: Context) {
    private val radio = context.getSystemService(WifiManager::class.java)
    private val adapter get() = context.getSystemService(BluetoothManager::class.java)?.adapter
    private val connections = context.getSystemService(ConnectivityManager::class.java)
    private val saved = context.getSharedPreferences("around", Context.MODE_PRIVATE)

    fun senses() = Senses(
        PERMISSIONS.all { context.checkSelfPermission(it) == PackageManager.PERMISSION_GRANTED },
        context.getSystemService(LocationManager::class.java)?.isLocationEnabled == true, radio?.isWifiEnabled == true,
        adapter?.state == BluetoothAdapter.STATE_ON,
    )

    // --- Wi-Fi networks

    suspend fun wifi(found: (List<Thing>) -> Unit): String? {
        val radio = radio ?: return "This phone has no Wi-Fi."
        if (!radio.isWifiEnabled) return null
        val ready = CompletableDeferred<Boolean>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                ready.complete(intent.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, false))
            }
        }
        ContextCompat.registerReceiver(context, receiver, IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION), ContextCompat.RECEIVER_EXPORTED)
        val fresh = try {
            @Suppress("DEPRECATION") // There is no other way to ask for a scan.
            val started = radio.startScan()
            // What the phone heard a moment ago is shown at once.
            found(heard(radio))
            started && withTimeoutOrNull(10_000) { ready.await() } == true
        } finally {
            context.unregisterReceiver(receiver)
        }
        found(heard(radio))
        return if (fresh) null else "Android did not run a new Wi-Fi search. It allows four in two minutes. These networks are from the last few minutes, so some may be missing or gone."
    }

    private fun heard(radio: WifiManager): List<Thing> = networks(
        radio.scanResults.orEmpty().filter { SystemClock.elapsedRealtime() - it.timestamp / 1000 < RECENT_MS }.map {
            @Suppress("DEPRECATION") // The replacement exists only from Android 13 on.
            Beacon(it.SSID, it.BSSID.orEmpty().lowercase(), it.capabilities.orEmpty(), it.level, it.frequency)
        },
        net()?.id,
    )

    // --- Bluetooth

    suspend fun bluetooth(found: (List<Thing>) -> Unit): String? = coroutineScope {
        val adapter = adapter ?: return@coroutineScope "This phone has no Bluetooth."
        if (adapter.state != BluetoothAdapter.STATE_ON) return@coroutineScope null
        val heard = ConcurrentHashMap<String, Advert>()
        val paired = adapter.bondedDevices.orEmpty().map { it.address }.toSet()
        fun add(advert: Advert) { heard.merge(advert.address, advert) { old, new -> new.after(old) } }
        val show = launch {
            while (true) {
                delay(600)
                found(heard.values.map { bluetooth(it, it.address in paired) })
            }
        }
        var failed = false
        val quiet = object : ScanCallback() {
            override fun onScanResult(type: Int, result: ScanResult) = add(advert(result))
            override fun onBatchScanResults(results: List<ScanResult>) = results.forEach { add(advert(it)) }
            override fun onScanFailed(error: Int) { failed = true }
        }
        val fast = ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build()
        val low = adapter.bluetoothLeScanner
        try {
            low?.startScan(null, fast, quiet)
            delay(LOW_ENERGY_MS)
        } finally {
            // Bluetooth may have been turned off in the meantime.
            if (adapter.state == BluetoothAdapter.STATE_ON) low?.stopScan(quiet)
        }
        // One after the other, because many phones cannot do both at the same time.
        val classic = classic(adapter, ::add)
        show.cancel()
        found(heard.values.map { bluetooth(it, it.address in paired) })
        if (failed || low == null || !classic) "The Bluetooth search did not run completely. Turning Bluetooth off and on usually helps." else null
    }

    /** Headphones, TVs and computers that wait for a connection. The phone does not connect to them. */
    private suspend fun classic(adapter: BluetoothAdapter, add: (Advert) -> Unit): Boolean {
        val ended = CompletableDeferred<Unit>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == BluetoothAdapter.ACTION_DISCOVERY_FINISHED) ended.complete(Unit)
                val device = IntentCompat.getParcelableExtra(intent, BluetoothDevice.EXTRA_DEVICE, BluetoothDevice::class.java) ?: return
                add(
                    Advert(
                        device.address, intent.getShortExtra(BluetoothDevice.EXTRA_RSSI, -90).toInt(), intent.getStringExtra(BluetoothDevice.EXTRA_NAME),
                        major = device.bluetoothClass?.majorDeviceClass, type = device.bluetoothClass?.deviceClass,
                    ),
                )
            }
        }
        val wanted = IntentFilter(BluetoothDevice.ACTION_FOUND).apply { addAction(BluetoothAdapter.ACTION_DISCOVERY_FINISHED) }
        ContextCompat.registerReceiver(context, receiver, wanted, ContextCompat.RECEIVER_EXPORTED)
        try {
            if (!adapter.startDiscovery()) return false
            withTimeoutOrNull(CLASSIC_MS) { ended.await() }
            return true
        } finally {
            context.unregisterReceiver(receiver)
            if (adapter.state == BluetoothAdapter.STATE_ON) adapter.cancelDiscovery()
        }
    }

    private fun advert(result: ScanResult): Advert {
        val record = result.scanRecord
        val makers = record?.manufacturerSpecificData
        return Advert(
            result.device.address, result.rssi, record?.deviceName,
            if (makers == null) emptyMap() else (0 until makers.size()).associate { makers.keyAt(it) to makers.valueAt(it) },
            record?.serviceUuids.orEmpty().mapNotNull { short(it.uuid) }.toSet(),
            record?.serviceData.orEmpty().mapNotNull { (id, data) -> short(id.uuid)?.let { it to data } }.toMap(),
        )
    }

    /** Reports the strength of one device until it is cancelled. */
    suspend fun follow(address: String, heard: (Int) -> Unit) {
        val low = adapter?.takeIf { it.state == BluetoothAdapter.STATE_ON }?.bluetoothLeScanner ?: return
        val callback = object : ScanCallback() {
            override fun onScanResult(type: Int, result: ScanResult) = heard(result.rssi)
        }
        try {
            low.startScan(listOf(ScanFilter.Builder().setDeviceAddress(address).build()), ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build(), callback)
            delay(Long.MAX_VALUE)
        } finally {
            if (adapter?.state == BluetoothAdapter.STATE_ON) low.stopScan(callback)
        }
    }

    // --- The owner's own network

    @Suppress("DEPRECATION") // The replacement answers later through a callback, and Android 9 does not have it.
    fun net(): HomeNet? {
        val info = radio?.connectionInfo ?: return null
        val id = info.bssid?.lowercase()?.takeIf { it != "02:00:00:00:00:00" && it != "00:00:00:00:00:00" } ?: return null
        val name = clean(info.ssid?.removeSurrounding("\""))?.takeIf { it != "<unknown ssid>" } ?: return null
        return HomeNet(name, id, key(name, id) in mine())
    }

    private fun key(name: String, id: String) = "$id $name"
    private fun mine(): Set<String> = saved.getStringSet("mine", null).orEmpty()
    fun remember(net: HomeNet, mine: Boolean) = saved.edit().putStringSet("mine", if (mine) mine() + key(net.name, net.id) else mine() - key(net.name, net.id)).apply()

    /** The Wi-Fi itself, also when a VPN or mobile data carries the other traffic. */
    @Suppress("DEPRECATION")
    private fun wifiNetwork(): Network? = connections.allNetworks.firstOrNull {
        connections.getNetworkCapabilities(it)?.run { hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !hasTransport(NetworkCapabilities.TRANSPORT_VPN) } == true
    }

    suspend fun home(found: (List<Thing>) -> Unit): String? {
        // Asked again, because the phone may have changed to another network since the owner's answer.
        if (net()?.mine != true) return "The Wi-Fi changed, so its devices were not looked at."
        // Just after the phone wakes up it is on the Wi-Fi before it has an address there.
        var network = wifiNetwork()
        var link = network?.let(connections::getLinkProperties)
        for (wait in 1..10) {
            if (link?.linkAddresses.orEmpty().any { it.address is Inet4Address }) break
            delay(800)
            network = wifiNetwork()
            link = network?.let(connections::getLinkProperties)
        }
        if (network == null || link == null) return "The Wi-Fi connection was lost, so its devices were not looked at."
        val own = link.linkAddresses.firstOrNull { it.address is Inet4Address } ?: return "This Wi-Fi gives no ordinary address, so its devices cannot be looked at."
        val (addresses, cut) = neighbours(own.address.hostAddress.orEmpty(), own.prefixLength)
        if (addresses.isEmpty()) return "This does not look like a home network, so its devices were not looked at."
        val gateway = link.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }?.gateway?.hostAddress
        val laptop = LocalState(context).enrollment?.server?.let { java.net.URI.create(it).host }
        val hosts = ConcurrentHashMap<String, Host>()
        Lan(network::bindSocket, network::bindSocket, link.interfaceName?.let(NetworkInterface::getByName)).look(addresses) { new ->
            val seen = new.copy(gateway = new.ip == gateway, laptop = new.ip == laptop)
            hosts.merge(new.ip, seen) { old, more -> old + more }?.let { found(listOf(home(it))) }
        }
        return when {
            hosts.keys.none { it != gateway } -> "No other device answered on your Wi-Fi. Some routers keep their devices apart, and then this phone cannot see them."
            cut -> "Your network is large. Only the 254 addresses nearest to this phone were looked at."
            else -> null
        }
    }

    companion object {
        private const val RECENT_MS = 180_000L
        private const val LOW_ENERGY_MS = 7_000L
        private const val CLASSIC_MS = 8_000L

        /** Android gives the names of networks and devices nearby only to apps that may know the location, because they reveal it. */
        val PERMISSIONS = listOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION) +
            if (Build.VERSION.SDK_INT >= 31) listOf(Manifest.permission.BLUETOOTH_SCAN, Manifest.permission.BLUETOOTH_CONNECT) else emptyList()
    }
}
