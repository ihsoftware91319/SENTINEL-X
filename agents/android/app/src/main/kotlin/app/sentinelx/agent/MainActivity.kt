package app.sentinelx.agent

import android.app.Application
import android.app.KeyguardManager
import android.hardware.Sensor
import android.hardware.SensorManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** A server waiting for the owner to compare its fingerprint with the dashboard. */
data class Candidate(val server: String, val fingerprint: String)

/** The anti-theft watch, as the screen shows it. */
data class WatchView(
    val on: Boolean = false,
    /** Whether this phone has a screen lock, and the sensor that the guard needs. */
    val lockSet: Boolean = true,
    val accelerometer: Boolean = true,
    val carryDetector: Boolean = false,
    val live: Live = Live(),
    val estimate: Estimate? = null,
    val loud: Boolean = true,
    val trusted: Trusted? = null,
    val nearby: Boolean? = null,
    val paired: List<Trusted>? = null,
    val last: GuardRun? = null,
    val stopped: Pair<Long, Long>? = null,
    val tested: Pair<Long, Map<String, Int>>? = null,
)

data class UiState(
    val watch: WatchView = WatchView(),
    val testing: Boolean = false,
    val checked: CheckInfo? = null,
    val events: List<Event> = emptyList(),
    /** Null until this screen's first check, because the list is not kept. */
    val apps: List<InstalledApp>? = null,
    val systemApps: Int = 0,
    /** Where this app itself came from. */
    val fromStore: Boolean = false,
    val checking: Boolean = false,
    val checkError: String? = null,
    val alertsAllowed: Boolean = true,
    val waiting: Int = 0,
    val enrollment: Enrollment? = null,
    val candidate: Candidate? = null,
    val capabilities: List<Capability> = emptyList(),
    val lastReport: LastReport? = null,
    val revoked: Boolean = false,
    val busy: Boolean = false,
    val error: String? = null,
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val reporter = Reporter(app)
    private val history by lazy { History.of(app) }
    private val guard by lazy { Guard(app) }
    private val alerts = Alerts(app)
    private val state = MutableStateFlow(UiState())
    val ui = state.asStateFlow()

    init {
        // From the first start on, whether or not a computer is ever connected.
        CheckWorker.schedule(app)
        viewModelScope.launch(Dispatchers.IO) { refresh() }
        viewModelScope.launch(Dispatchers.IO) { WatchService.now.collect { refresh() } }
    }

    private fun lookAtWatch(): WatchView {
        val app = getApplication<Application>()
        val saved = WatchState(app)
        val sensors = app.getSystemService(SensorManager::class.java)
        return WatchView(
            saved.on, app.getSystemService(KeyguardManager::class.java).isDeviceSecure, sensors.getDefaultSensor(Sensor.TYPE_ACCELEROMETER) != null,
            sensors.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION) != null, WatchService.now.value,
            if (saved.on) estimate(saved.signals, System.currentTimeMillis()) else null,
            saved.loud, saved.trusted, saved.signals.nearby, pairedDevices(app), saved.last, saved.stopped, saved.tested,
        )
    }

    /** Runs a change of the watch, then shows what came of it. */
    fun watch(change: (Application) -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            change(getApplication())
            refresh()
        }
    }

    fun choose(device: Trusted?) = watch { app ->
        WatchState(app).run {
            trusted = device
            change { it.copy(nearby = null, nearbyLostAt = 0) }
        }
    }

    fun testSensors() {
        if (state.value.testing) return
        state.update { it.copy(testing = true) }
        watch { app ->
            WatchState(app).tested = System.currentTimeMillis() to testSensors(app)
            state.update { it.copy(testing = false) }
        }
    }

    fun tryAlarm() = watch { app ->
        val siren = Siren(app)
        try {
            siren.sound(WatchState(app).loud)
            Thread.sleep(3_000)
        } finally {
            siren.stop()
        }
    }

    @Synchronized
    private fun refresh() {
        val watch = lookAtWatch()
        // Some phones have a broken keystore. The screen must still open and say so.
        val storage = runCatching { KeystoreSigner.load()?.storage }.getOrNull()
        val checked = history.checked()
        val found = Probes(getApplication(), storage, checked).detect()
        val events = history.events()
        val waiting = history.waitingCount()
        val local = reporter.state
        val allowed = alerts.allowed()
        state.update {
            it.copy(
                watch = watch, checked = checked, events = events, waiting = waiting, alertsAllowed = allowed, enrollment = local.enrollment,
                lastReport = local.lastReport, revoked = local.revoked, capabilities = found,
            )
        }
    }

    /** Checks the phone, then reports. Being away from home is not an error on this screen. */
    fun check() {
        if (state.value.checking) return
        state.update { it.copy(checking = true, checkError = null) }
        viewModelScope.launch(Dispatchers.IO) {
            WatchService.ensure(getApplication())
            val error = try {
                val phone = guard.check()
                state.update { it.copy(apps = phone.apps, systemApps = phone.systemApps, fromStore = phone.selfFromStore) }
                null
            } catch (e: Exception) {
                "The check failed: ${e.javaClass.simpleName}. Nothing can be said about this phone until it works."
            }
            refresh()
            state.update { it.copy(checking = false, checkError = error) }
            if (state.value.enrollment != null && !state.value.revoked) report(quiet = true)
        }
    }

    fun mark(event: Event, known: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            history.mark(event, known)
            refresh()
        }
    }

    private fun work(quiet: Boolean = false, block: () -> Unit) {
        if (state.value.busy) return
        state.update { it.copy(busy = true, error = null) }
        viewModelScope.launch(Dispatchers.IO) {
            val error = try {
                block()
                null
            } catch (e: IllegalArgumentException) {
                e.message
            } catch (e: ServerException) {
                e.message
            } catch (e: IOException) {
                "Cannot reach the computer. Check that it is on, that SENTINEL X was started there with --phone, and that both are on the same Wi-Fi. (${e.javaClass.simpleName})"
            } catch (e: Exception) {
                "Something went wrong: ${e.javaClass.simpleName}"
            }
            refresh()
            state.update { it.copy(busy = false, error = error.takeUnless { quiet }) }
        }
    }

    fun connect(address: String) = work {
        val server = normalizeServer(address)
        val fingerprint = fetchFingerprint(server)
        state.update { it.copy(candidate = Candidate(server, fingerprint)) }
    }

    fun reject() = state.update { it.copy(candidate = null, error = null) }

    fun enroll(candidate: Candidate, code: String) = work {
        reporter.enroll(candidate.server, candidate.fingerprint, code)
        state.update { it.copy(candidate = null) }
        reporter.report()
    }

    fun move(address: String) = work {
        reporter.move(address)
        reporter.report()
    }

    fun report(quiet: Boolean = false) = work(quiet) { reporter.report() }

    fun forget() = work { reporter.forget() }
}

/** The master plan's colours. */
private val Colors = darkColorScheme(
    primary = Color(0xFF18B8D5), onPrimary = Color(0xFF090D14), background = Color(0xFF090D14), surface = Color(0xFF090D14),
    onSurface = Color(0xFFE4EDF5), onBackground = Color(0xFFE4EDF5), surfaceContainer = Color(0xFF151E2B),
    onSurfaceVariant = Color(0xFFA6B3C2), outline = Color(0xFF8292A5), outlineVariant = Color(0xFF1C2938),
    error = Color(0xFFF06470), tertiary = Color(0xFFE7AD52), secondary = Color(0xFF37C98A),
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val bars = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        enableEdgeToEdge(bars, bars)
        setContent {
            MaterialTheme(Colors) {
                Surface(Modifier.fillMaxSize()) { App() }
            }
        }
    }
}
