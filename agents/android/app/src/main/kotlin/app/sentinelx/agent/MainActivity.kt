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
import androidx.compose.material3.Surface
import androidx.compose.ui.Modifier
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

/** The lookout, as the screen shows it. */
data class LookoutView(val on: Boolean = false, val live: LookoutLive = LookoutLive(), val last: LookInfo? = null, val memory: Memory = Memory(salt = ""))

/** The attack drill: what it has shown so far of [total], and the last finished one. */
data class DrillView(val running: Boolean = false, val shown: List<Imitation> = emptyList(), val total: Int = 0, val last: DrillReport? = null, val error: String? = null)

data class UiState(
    val drill: DrillView = DrillView(),
    val watch: WatchView = WatchView(),
    val lookout: LookoutView = LookoutView(),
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
        viewModelScope.launch(Dispatchers.IO) { LookoutService.now.collect { refresh() } }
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

    /** Runs a change of the watch or the lookout, then shows what came of it. */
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
        val lookout = LookoutState(getApplication()).run { LookoutView(on, LookoutService.now.value, last, if (on) memory else Memory(salt = "")) }
        // Some phones have a broken keystore. The screen must still open and say so.
        val storage = runCatching { KeystoreSigner.load()?.storage }.getOrNull()
        val checked = history.checked()
        val found = Probes(getApplication(), storage, checked).detect()
        val events = history.events()
        val waiting = history.waitingCount()
        val drilled = DrillState(getApplication()).last
        val local = reporter.state
        val allowed = alerts.allowed()
        state.update {
            it.copy(
                drill = it.drill.copy(last = drilled), watch = watch, lookout = lookout, checked = checked, events = events, waiting = waiting, alertsAllowed = allowed, enrollment = local.enrollment,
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
            LookoutService.ensure(getApplication(), visible = true)
            NamesService.load(getApplication())
            NamesService.ensure(getApplication())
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

    fun drill() {
        if (state.value.drill.running) return
        state.update { it.copy(drill = DrillView(running = true, last = it.drill.last)) }
        viewModelScope.launch(Dispatchers.IO) {
            val error = try {
                Drill(getApplication()).run { result, total ->
                    state.update { it.copy(drill = it.drill.copy(shown = it.drill.shown + result, total = total)) }
                    // Slow enough to follow with the eyes. The rules need no time.
                    Thread.sleep(350)
                }
                null
            } catch (e: Exception) {
                "The drill failed: ${e.javaClass.simpleName}. It says nothing about the protection."
            }
            refresh()
            state.update { it.copy(drill = DrillView(last = it.drill.last, error = error)) }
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
                "Cannot reach the computer. Check that it is on, that SENTINEL X runs there, and that both are on the same Wi-Fi. (${e.javaClass.simpleName})"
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

    fun report(quiet: Boolean = false) = work(quiet) { reporter.report(eager = true) }

    fun find() = work {
        reporter.find()
        reporter.report()
    }

    fun forget() = work { reporter.forget() }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val bars = SystemBarStyle.dark(android.graphics.Color.TRANSPARENT)
        enableEdgeToEdge(bars, bars)
        setContent {
            Look {
                Surface(Modifier.fillMaxSize()) { Guarded { App() } }
            }
        }
    }
}
