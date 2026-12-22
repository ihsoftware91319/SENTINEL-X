package app.sentinelx.agent

import android.app.Application
import android.os.Bundle
import android.text.format.DateUtils
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.compose.viewModel
import java.io.IOException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** A server waiting for the owner to compare its fingerprint with the dashboard. */
data class Candidate(val server: String, val fingerprint: String)

data class UiState(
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
    private val state = MutableStateFlow(UiState())
    val ui = state.asStateFlow()

    init {
        refresh()
    }

    private fun refresh() = viewModelScope.launch(Dispatchers.IO) {
        // Some phones have a broken keystore. The screen must still open and say so.
        val storage = runCatching { KeystoreSigner.load()?.storage }.getOrNull()
        val found = Probes(getApplication(), storage).detect()
        val local = reporter.state
        state.update {
            it.copy(enrollment = local.enrollment, lastReport = local.lastReport, revoked = local.revoked, capabilities = found)
        }
    }

    private fun work(block: () -> Unit) {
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
                "Cannot reach the server. Check the address and that both devices are on the same network. (${e.javaClass.simpleName})"
            } catch (e: Exception) {
                "Something went wrong: ${e.javaClass.simpleName}"
            }
            refresh().join()
            state.update { it.copy(busy = false, error = error) }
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

    fun report() = work { reporter.report() }

    fun forget() = work { reporter.forget() }
}

private val Colors = darkColorScheme(
    primary = Color(0xFF58B7E6), onPrimary = Color(0xFF06202D), background = Color(0xFF0C0E11),
    surface = Color(0xFF0C0E11), onSurface = Color(0xFFE7EAEE), onBackground = Color(0xFFE7EAEE),
    onSurfaceVariant = Color(0xFFA9B2BD), outline = Color(0xFF6B7683), outlineVariant = Color(0xFF272C34),
    error = Color(0xFFEE6F68),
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

@Composable
private fun App(model: MainViewModel = viewModel()) {
    val ui by model.ui.collectAsStateWithLifecycle()
    Column(
        Modifier.verticalScroll(rememberScrollState()).safeDrawingPadding().padding(20.dp).widthIn(max = 560.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Text("SENTINEL X", style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        val enrollment = ui.enrollment
        val candidate = ui.candidate
        when {
            enrollment != null -> Enrolled(ui, enrollment, model)
            candidate != null -> Confirm(ui, candidate, model)
            else -> Connect(ui, model)
        }
        ui.error?.let {
            Text(it, Modifier.semantics { liveRegion = LiveRegionMode.Polite }, color = MaterialTheme.colorScheme.error)
        }
        HorizontalDivider()
        Heading("What this phone supports")
        ui.capabilities.forEach { c ->
            Column {
                Text("${NAMES[c.key] ?: c.key}: ${LABELS.getValue(c.status)}")
                Soft(c.detail)
            }
        }
    }
}

@Composable
private fun Heading(text: String) =
    Text(text, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)

@Composable
private fun Soft(text: String) =
    Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)

@Composable
private fun Connect(ui: UiState, model: MainViewModel) {
    var address by rememberSaveable { mutableStateOf("") }
    Heading("Connect to your backend")
    Soft("The backend must be running with TLS on your home network. The address looks like 192.168.1.10:8765.")
    OutlinedTextField(
        address, { address = it }, Modifier.fillMaxWidth(), label = { Text("Address") }, singleLine = true,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
    )
    Button({ model.connect(address) }, enabled = !ui.busy && address.isNotBlank()) {
        Text(if (ui.busy) "Connecting…" else "Connect")
    }
}

@Composable
private fun Confirm(ui: UiState, candidate: Candidate, model: MainViewModel) {
    var code by rememberSaveable { mutableStateOf("") }
    Heading("Is this your server?")
    Soft("In the dashboard, choose Enroll a device. The certificate fingerprint there must match this one exactly.")
    Text(candidate.fingerprint.chunked(4).joinToString(" "), fontFamily = FontFamily.Monospace)
    Soft("If it matches, enter the enrollment code shown beside it. If it does not, something else is answering at this address.")
    OutlinedTextField(
        code, { code = it }, Modifier.fillMaxWidth(), label = { Text("Enrollment code") }, singleLine = true,
        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters, autoCorrectEnabled = false),
    )
    Button({ model.enroll(candidate, code) }, enabled = !ui.busy && code.isNotBlank()) {
        Text(if (ui.busy) "Enrolling…" else "It matches, enroll")
    }
    TextButton({ model.reject() }, enabled = !ui.busy) { Text("It does not match") }
}

@Composable
private fun Enrolled(ui: UiState, enrollment: Enrollment, model: MainViewModel) {
    if (!ui.revoked) {
        val lifecycle = LocalLifecycleOwner.current.lifecycle
        LaunchedEffect(lifecycle) {
            lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                while (true) {
                    model.report()
                    delay(60_000)
                }
            }
        }
    }
    Heading(if (ui.revoked) "This phone was revoked" else "Enrolled")
    Text("${enrollment.name}\n${enrollment.server}")
    val last = ui.lastReport
    Soft(
        when {
            ui.revoked -> "The owner revoked it, so reporting has stopped. Forget this phone to enroll it again."
            last == null -> "No report sent yet."
            last.error != null -> "The last report failed: ${last.error}"
            else -> "Last report ${DateUtils.getRelativeTimeSpanString(last.at)}."
        },
    )
    if (!ui.revoked) {
        Soft("Reports are sent every minute while this screen is open, and about every 15 minutes otherwise. Battery saving can delay them.")
        Button({ model.report() }, enabled = !ui.busy) { Text(if (ui.busy) "Reporting…" else "Report now") }
    }
    var confirming by rememberSaveable { mutableStateOf(false) }
    if (!confirming) {
        OutlinedButton({ confirming = true }, enabled = !ui.busy) { Text("Forget this phone") }
    } else {
        Text("This deletes the phone's key. Revoke it in the dashboard as well.")
        OutlinedButton({ confirming = false; model.forget() }, enabled = !ui.busy) { Text("Delete key and forget") }
        TextButton({ confirming = false }) { Text("Keep it") }
    }
}

private val LABELS = mapOf(
    Status.AVAILABLE to "Available", Status.LIMITED to "Limited", Status.UNAVAILABLE to "Unavailable",
    Status.PERMISSION_REQUIRED to "Needs permission", Status.HARDWARE_REQUIRED to "Needs hardware",
    Status.OS_RESTRICTED to "Blocked by Android", Status.FUTURE_COMPATIBLE to "Future device",
    Status.NOT_TESTED to "Not tested",
)

private val NAMES = mapOf(
    "system.info" to "System information", "security.config" to "Security settings", "identity.key" to "Device key protection",
    "biometric.prompt" to "Biometrics", "sensors.motion" to "Motion sensors", "sensors.registry" to "Sensor list",
    "bluetooth.companion" to "Bluetooth", "location.gps" to "GPS", "telephony.sim" to "SIM", "notifications.post" to "Notifications",
    "apps.inventory" to "Installed apps", "net.vpn" to "Connection monitoring", "net.usage" to "Traffic counters", "power.battery" to "Battery",
)
