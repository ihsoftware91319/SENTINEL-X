package app.sentinelx.agent

import android.Manifest
import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import android.text.format.DateUtils
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import kotlinx.coroutines.delay

private val TABS = listOf("Safety", "Guard", "Apps", "Laptop", "Phone")

@Composable
fun App(model: MainViewModel = viewModel()) {
    val ui by model.ui.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    LaunchedEffect(lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            // Also when you come back from the settings, so that a repair is seen at once.
            model.check()
            while (true) {
                delay(60_000)
                if (model.ui.value.run { enrollment != null && !revoked }) model.report(quiet = true)
            }
        }
    }
    Column(Modifier.safeDrawingPadding()) {
        Text("SENTINEL X", Modifier.padding(20.dp, 12.dp), style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.primary)
        PrimaryTabRow(tab) {
            TABS.forEachIndexed { i, name ->
                // The usual text has wide margins, and five names would not fit on a small phone.
                Tab(i == tab, { tab = i }) { Text(name, Modifier.padding(vertical = 14.dp), style = MaterialTheme.typography.labelLarge, maxLines = 1) }
            }
        }
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(20.dp).widthIn(max = 560.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (tab) {
                0 -> Safety(ui, model)
                1 -> GuardTab(ui, model)
                2 -> Apps(ui)
                3 -> Laptop(ui, model)
                else -> Phone(ui, model)
            }
        }
    }
}

@Composable
internal fun Heading(text: String) =
    Text(text, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)

@Composable
internal fun Soft(text: String) =
    Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)

@Composable
internal fun Box(content: @Composable ColumnScope.() -> Unit) = Card(
    Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(MaterialTheme.colorScheme.surfaceContainer, MaterialTheme.colorScheme.onSurface),
) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp), content = content) }

internal fun ago(at: Long): String =
    if (System.currentTimeMillis() - at < DateUtils.MINUTE_IN_MILLIS) "just now" else DateUtils.getRelativeTimeSpanString(at).toString()

internal fun moment(at: Long): String =
    DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT).format(Instant.ofEpochMilli(at).atZone(ZoneId.systemDefault()))

/** Opens a settings page, or the main settings on phones whose maker left that page out. */
private fun Context.openSettings(action: String, app: String? = null) {
    try {
        startActivity(Intent(action, app?.let { Uri.fromParts("package", it, null) }))
    } catch (_: ActivityNotFoundException) {
        startActivity(Intent(Settings.ACTION_SETTINGS))
    }
}

// --- Safety -------------------------------------------------------------------------------

@Composable
private fun Safety(ui: UiState, model: MainViewModel) {
    val context = LocalContext.current
    val open = ui.events.filter { it.open }.sortedBy { it.level != Level.SUSPICIOUS.key }
    val quiet = ui.events.filterNot { it.open }
    val checked = ui.checked
    // Reviewing a finding does not make it go away, so the screen must not sound as if it did.
    val remaining = quiet.filter { it.stillTrue(checked) }
    Heading(
        when {
            checked == null -> if (ui.checking) "Checking this phone…" else "Not checked yet"
            open.size == 1 -> "1 thing to look at"
            open.isNotEmpty() -> "${open.size} things to look at"
            remaining.isNotEmpty() -> "Nothing new"
            else -> "Nothing found"
        },
    )
    ui.checkError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    if (remaining.isNotEmpty()) {
        Text("Reviewed, but still true: ${remaining.joinToString("; ") { it.title }}.", color = MaterialTheme.colorScheme.tertiary)
    }
    if (checked != null) {
        Soft("Last check ${ago(checked.at)}. Looked at: ${checked.read.joinToString()}.")
        checked.missing.forEach { Text("Not checked, $it", color = MaterialTheme.colorScheme.tertiary) }
        checked.gap?.let { (from, to) ->
            Text(
                "No check ran from ${moment(from)} to ${moment(to)}. The phone was off, or its battery saving stopped the app.",
                color = MaterialTheme.colorScheme.tertiary,
            )
        }
    }
    OutlinedButton({ model.check() }, enabled = !ui.checking) { Text(if (ui.checking) "Checking…" else "Check now") }
    if (!ui.alertsAllowed) AllowAlerts(model)
    open.forEach { Finding(it, checked, model) }
    BackgroundNote()
    Soft("These are fixed rules about where apps came from and what they may do. They do not look inside apps, so keep Google Play Protect on.")
    if (quiet.isNotEmpty()) {
        var shown by rememberSaveable { mutableStateOf(false) }
        TextButton({ shown = !shown }) { Text(if (shown) "Hide what you reviewed" else "Show what you reviewed (${quiet.size})") }
        if (shown) quiet.forEach { Finding(it, checked, model) }
    }
}

/** The latest check found it again. What happens only once is over, so it does not count. */
private fun Event.stillTrue(checked: CheckInfo?) = checked != null && lastAt >= checked.at && rule !in Rules.ONCE

@Composable
private fun AllowAlerts(model: MainViewModel) {
    val context = LocalContext.current
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        // Android stops asking after two refusals. Then only the settings page helps.
        if (!granted) context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
        model.check()
    }
    Box {
        Text("Notifications are off, so you would not hear about a finding.")
        Button(
            {
                if (Build.VERSION.SDK_INT >= 33) ask.launch(Manifest.permission.POST_NOTIFICATIONS)
                else context.startActivity(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName))
            },
        ) { Text("Allow notifications") }
    }
}

@Composable
private fun BackgroundNote() {
    val context = LocalContext.current
    val free = context.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(context.packageName)
    Box {
        Text("Checks run about every 15 minutes, also without internet and with this app closed.")
        if (free) Soft("Battery saving is off for this app.")
        else {
            Soft("Battery saving may delay or stop them. To prevent that, choose All apps in the next screen, then SENTINEL X, then Don't optimise.")
            OutlinedButton({ context.openSettings(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS) }) { Text("Battery settings") }
        }
    }
}

@Composable
private fun Finding(e: Event, checked: CheckInfo?, model: MainViewModel) {
    val context = LocalContext.current
    var details by rememberSaveable(e.id) { mutableStateOf(false) }
    val suspicious = e.level == Level.SUSPICIOUS.key
    Box {
        Text(
            // A missing screen lock is a weakness, not a suspect.
            if (!suspicious) "Unusual" else if (e.app == null) "Important" else "Suspicious", style = MaterialTheme.typography.labelLarge,
            color = if (suspicious) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.tertiary,
        )
        Text(e.title, style = MaterialTheme.typography.titleMedium)
        if (checked != null && e.rule !in Rules.ONCE && !e.stillTrue(checked)) {
            Text("The latest check did not find this any more.", color = MaterialTheme.colorScheme.secondary)
        }
        Soft(e.reason)
        Text("What to do: ${e.action}")
        if (details) {
            e.factList().forEach { (label, value) -> Soft("$label: $value") }
            Soft("First seen: ${moment(e.firstAt)}")
            Soft("Last seen: ${moment(e.lastAt)}")
            Soft(if (e.inferred) "This is a conclusion from what Android reports." else "Android reports this directly.")
        }
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            when {
                e.rule.startsWith("theft.") -> {}
                e.app != null -> Button({ context.openSettings(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, e.app) }) { Text("Open app settings") }
                e.rule == "phone.usb_debugging" -> Button({ context.openSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS) }) { Text("Open settings") }
                e.rule == "phone.old_patch" -> Button({ context.openSettings(Settings.ACTION_DEVICE_INFO_SETTINGS) }) { Text("Open settings") }
                else -> Button({ context.openSettings(Settings.ACTION_SECURITY_SETTINGS) }) { Text("Open settings") }
            }
            if (e.open) OutlinedButton({ model.mark(e, true) }) { Text("I know this") }
            else if (e.known) OutlinedButton({ model.mark(e, false) }) { Text("Tell me again") }
            TextButton({ details = !details }) { Text(if (details) "Less" else "Evidence") }
        }
        if (!e.open) Soft(if (e.known) "You said that you know this." else "You reviewed this in the dashboard.")
    }
}

// --- Apps ---------------------------------------------------------------------------------

@Composable
private fun Apps(ui: UiState) {
    val context = LocalContext.current
    Heading("Apps you added")
    val apps = ui.apps
    if (apps == null) {
        Soft(if (ui.checking) "Reading the list…" else "The list could not be read.")
        return
    }
    val outside = apps.count { it.origin == Origin.OUTSIDE }
    Soft("${apps.size} ${if (apps.size == 1) "app" else "apps"}, $outside not from a known store. ${ui.systemApps} more came with the phone and are not judged. This list stays on the phone.")
    Soft(
        "SENTINEL X does not judge or count itself. " +
            if (ui.fromStore) "It came from a known store." else "It did not come from a known store either: you installed it from a file or over USB.",
    )
    apps.sortedWith(compareBy({ it.origin != Origin.OUTSIDE }, { -it.powers.size }, { -it.granted.size }, { it.name.lowercase() })).forEach { app ->
        Box {
            Text(app.name, style = MaterialTheme.typography.titleMedium)
            Text(
                if (app.origin == Origin.STORE) "From ${app.installer}" else "Not from a known store${app.installer?.let { ", installed by $it" }.orEmpty()}",
                color = if (app.origin == Origin.STORE) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.tertiary,
            )
            if (app.powers.isNotEmpty()) Text("Special access: ${app.powers.joinToString { it.text }}")
            Soft(if (app.granted.isEmpty()) "May use none of the sensitive data this app looks for." else "May use: ${app.granted.joinToString()}")
            if (!app.visible) Soft("It has no icon on the home screen.")
            OutlinedButton({ context.openSettings(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, app.id) }) { Text("App settings") }
        }
    }
}

// --- Laptop -------------------------------------------------------------------------------

@Composable
private fun Laptop(ui: UiState, model: MainViewModel) {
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
}

@Composable
private fun AddressField(value: String, change: (String) -> Unit) = OutlinedTextField(
    value, change, Modifier.fillMaxWidth(), label = { Text("Address") }, singleLine = true,
    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
)

@Composable
private fun Connect(ui: UiState, model: MainViewModel) {
    var address by rememberSaveable { mutableStateOf("") }
    Heading("Connect to your laptop")
    Soft("This is optional. The phone checks itself without it. Connected, its findings also show in the dashboard.")
    Soft("The laptop must run SENTINEL X with --phone, and both must be on the same Wi-Fi. The address looks like 192.168.1.10:8766.")
    AddressField(address) { address = it }
    Button({ model.connect(address) }, enabled = !ui.busy && address.isNotBlank()) {
        Text(if (ui.busy) "Connecting…" else "Connect")
    }
}

@Composable
private fun Confirm(ui: UiState, candidate: Candidate, model: MainViewModel) {
    var code by rememberSaveable { mutableStateOf("") }
    Heading("Is this your laptop?")
    Soft("In the dashboard, choose Enroll a device. The fingerprint there must match this one exactly.")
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
    Heading(if (ui.revoked) "This phone was revoked" else "Connected to your laptop")
    Text("${enrollment.name}\n${enrollment.server}")
    val last = ui.lastReport
    Soft(
        when {
            ui.revoked -> "Reporting has stopped. The phone keeps checking itself. Forget the laptop to enroll again."
            last == null -> "No report sent yet."
            last.error != null -> "The laptop could not be reached ${ago(last.at)}. That is normal away from home or while it is off."
            else -> "Last report ${ago(last.at)}."
        },
    )
    if (!ui.revoked) {
        if (ui.waiting > 0) Soft("${ui.waiting} ${if (ui.waiting == 1) "finding waits" else "findings wait"} here and will be sent once.")
        Button({ model.report() }, enabled = !ui.busy) { Text(if (ui.busy) "Reporting…" else "Report now") }
        var moving by rememberSaveable { mutableStateOf(false) }
        var address by rememberSaveable { mutableStateOf("") }
        if (!moving) TextButton({ moving = true }) { Text("The laptop has a new address") }
        else {
            Soft("The laptop shows its address when it starts. The app accepts only the same laptop.")
            AddressField(address) { address = it }
            Button({ moving = false; model.move(address) }, enabled = !ui.busy && address.isNotBlank()) { Text("Use this address") }
        }
    }
    HorizontalDivider()
    var confirming by rememberSaveable { mutableStateOf(false) }
    if (!confirming) {
        OutlinedButton({ confirming = true }, enabled = !ui.busy) { Text("Forget the laptop") }
    } else {
        Text("This deletes the phone's key. Its own history stays. Revoke the phone in the dashboard as well.")
        OutlinedButton({ confirming = false; model.forget() }, enabled = !ui.busy) { Text("Delete key and forget") }
        TextButton({ confirming = false }) { Text("Keep it") }
    }
}

// --- Phone --------------------------------------------------------------------------------

@Composable
private fun Phone(ui: UiState, model: MainViewModel) {
    Heading("What this phone supports")
    SensorTest(ui, model)
    ui.capabilities.forEach { c ->
        Column {
            Text("${NAMES[c.key] ?: c.key}: ${LABELS.getValue(c.status)}")
            Soft(c.detail)
        }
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
    "presence.estimate" to "Owner presence", "theft.guard" to "Anti-theft guard",
    "bluetooth.companion" to "Bluetooth", "location.gps" to "GPS", "telephony.sim" to "SIM", "notifications.post" to "Notifications",
    "guard.local" to "Checks on this phone", "apps.inventory" to "Installed apps", "net.vpn" to "Connection monitoring",
    "net.usage" to "Traffic counters", "power.battery" to "Battery",
)
